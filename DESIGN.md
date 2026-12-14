# fortiprint: design

Fortiprint applies the PLoB approach (*Post-Logon Behaviour Fingerprinting and Detection*,
Splunk, Aug 2025) to **FortiGate traffic logs**. It uses only IP-level metadata: source and
destination IP, port and protocol, firewall action, byte counts and timing. It needs no
endpoint telemetry, usernames or payloads.

PLoB looks at Windows 4624/4688 events: who logged on and which processes they ran. Fortiprint
asks the same question with network data: **once a host becomes active, what does it talk to,
how fast, and in what shape?**

## 1. Pipeline

```
FortiGate syslog / FAZ CSV
        │  parser.py         key=value or CSV → Flow(ts, srcip, dstip, dstport, proto, action, bytes…)
        ▼
  sessionize.py              per source IP: a new "session" starts after idle_gap (30 min) of silence;
        │                    analyse only the first `window` seconds (15 min), the post-logon window
        ▼
  graph.py                   Host ─STARTED→ Session ─CONNECTED{service, flows, bytes, blocked}→ Peer
        │                    (in memory; exported to Neo4j as Cypher)
        ▼
  baseline.py                per-host history (peers, services, subnets) + global peer popularity
        │
        ▼
  fingerprint.py             Key Signals (novelty / pace / structure) placed first, then the summary
        │                    → text (for neural embedders) + weighted tokens (for the local embedder)
        ▼
  embed.py                   hashing (default, local) | sentence-transformers | OpenAI text-embedding-3-large
        ▼
  store.py                   cosine nearest-neighbour search: NumPy (default) | Milvus
        ▼
  engine.py                  OUTLIER: best baseline match < outlier_threshold
        │                    CLUSTER: near-identical sessions from ≥3 different source IPs, carrying signals
        ▼
  analyst.py                 context-aware triage: heuristic (offline) | Claude (JSON-schema output)
```

## 2. How PLoB concepts map to network data

| PLoB (Windows)                     | fortiprint (FortiGate)                                              |
|-----------------------------------|----------------------------------------------------------------------|
| User + host identity              | Source IP                                                            |
| Logon event 4624                  | Source IP becomes active after `idle_gap` seconds of silence         |
| Process tree (4688)               | Fan-out of (destination, service) edges                              |
| Novel command line for this user  | Service, internal peer or subnet this host has never used; external peer no baseline host has used |
| Rapid execution (mean delta)      | Machine-speed internal fan-out bursts; metronomic beacons            |
| Many child processes              | Horizontal sweeps, vertical scans, lateral admin-protocol fan-out, high deny ratio, lopsided uploads |
| Neo4j graph                       | `graph.py` (Cypher export)                                           |
| text-embedding-3-large + Milvus   | Pluggable embedder and store; the default runs fully offline         |
| Outlier < 0.92 / Cluster > 0.99   | Same two rules; thresholds depend on the embedder (`fortiprint tune`) |
| Context-aware AI analyst          | Prompt changes with the anomaly type; JSON output with risk score    |

## 3. The fingerprint: signals first

The main lesson in the blog post: a plain activity summary makes a malicious session look like
any other session that uses the same common services. Each fingerprint therefore starts with
**Key Signals**, then gives the summary:

```
Key Signals: Novel services for this host: 3389/tcp | Machine-speed internal fan-out: 88 distinct
internal peers within 10s | Horizontal sweep: 88 hosts on 445/tcp, 88 hosts on 3389/tcp | Lateral
admin-protocol fan-out (RDP/SMB) to 86 internal hosts | Lopsided outbound transfer: 760MB to
185.220.101.47 | ... Session Summary: Host 10.10.1.23 active from 2026-12-10 08:41 UTC for 592s.
234 flows to 104 peers (88 internal, 16 external), 6 services: 3389/tcp x94, 445/tcp x91, ...
```

| Pillar    | Signal                    | Rule (defaults in `config.py`) |
|-----------|---------------------------|--------------------------------|
| Novelty   | `novel_service`           | Allowed service never used by this host (severity 3 if it's an admin port) |
| Novelty   | `novel_internal_peer` / `_subnet` | Internal host or /24 never contacted before |
| Novelty   | `rare_external_peer`      | External IP contacted by ≤ `rare_peer_max_sources` baseline hosts, with ≥3 flows or >1 MB |
| Pace      | `machine_speed_fanout`    | ≥20 distinct *internal* peers within 10 s (browsers fan out externally, scanners internally) |
| Pace      | `periodic_beacon`         | ≥6 flows to a peer **new to this host**, interval ≥5 s, coefficient of variation ≤0.10 |
| Structure | `horizontal_sweep`        | ≥15 hosts on one non-web service |
| Structure | `vertical_scan`           | ≥15 services on one host |
| Structure | `lateral_admin_fanout`    | SMB/RDP/WinRM/SSH/… to ≥5 internal hosts this host hasn't administered before |
| Structure | `high_deny_ratio`         | ≥30 % of flows blocked |
| Structure | `large_upload`            | ≥100 MB to an external peer with sent/received ≥10× |

Novelty is only judged once a host has `min_history` (3) sessions. Before that the host gets a
weak `new_host` signal. Blocked flows never enter a host's history, so a host doesn't "learn"
its own failed scans.

**Baseline sessions are fingerprinted in time order**, each against the host history *before*
it, exactly as live sessions are (`fingerprint_in_order`). The baseline therefore contains
ordinary novelty, such as a host's first print job or first visit to an app server, and a live
session with the same kind of novelty finds a neighbour. Fingerprinting the baseline against
the hosts' *final* profiles would strip every novelty token from it. On the 2,500-host stress
set that flagged 12% of a live day's benign sessions, against 1.6% in time order, while every
planted attack still ranked below all benign sessions
([splunk_app/stress/README.md](splunk_app/stress/README.md#3-detection-quality-at-scale)).

### Embedding

The default **hashing embedder** turns the fingerprint's weighted tokens into a 2048-dimension
L2-normalised vector using the signed hashing trick. Signal tokens weigh 2 to 6. Service tokens
weigh about 1 + log(count). Individual peer IPs weigh only 0.15. This is the token-space version
of "front-loading": signals dominate the vector direction, while ordinary browsing noise
(changing CDN IPs) barely moves it. It is deterministic, needs no GPU, and keeps firewall data
on-premises.

You can also embed `Fingerprint.text` with a neural embedder (`--embedder sentence-transformers`
or `openai`), as in the original post. Thresholds are embedder-specific, so re-run `tune`.

## 4. Detection

* **Outlier hunt.** For each new session, find its nearest neighbour across the whole baseline
  (any host). If the cosine similarity is below `outlier_threshold`, nothing like this session
  has been seen before. Fortiprint also reports `own_history_score` (the best match within the
  host's own past), so the analyst can tell "new for everyone" apart from "new for this host".
* **Cluster hunt.** PLoB flags sessions with similarity > 0.99. On a network, a single machine
  repeating itself is normal (NTP, backups, monitoring), and so is a fleet of identically
  imaged desktops. Fortiprint therefore calls a **cluster** only when:
  1. sessions from **different source IPs** reach similarity ≥ `cluster_threshold`
     (they are linked with union-find),
  2. the cluster spans ≥ `cluster_min_hosts` (3) hosts,
  3. (default) each member carries at least one key signal of severity ≥2, and
  4. no member has a near-exact match in the baseline: its nearest-neighbour score is below
     `cluster_max_nn` (0.98). Hosts that all do something the baseline already holds, on any
     host, are following a fleet routine, not running a campaign.

  The result is an "army of clones doing something unusual", which is the worm, botnet or
  credential-spraying pattern. Rule 4 matters at scale. Among thousands of workstations, a few
  always do the same mildly new thing on the same day, such as a first print job or a newly
  used app port. On the 2,500-host stress set, rules 1–3 alone flagged 245 benign sessions a day
  and rule 4 cut that to 6, with the planted botnet still clustered.
* **Auto-tuning (`fortiprint tune`).** Computes leave-one-out nearest-neighbour similarities
  over the baseline. The outlier threshold is the 0.5th percentile minus a 0.02 margin. This is
  the "auto-tuning thresholds" item from the blog's roadmap. The cluster threshold is *not*
  tuned. Every real fleet has near-identical cross-host sessions (NTP, updates, logons), so any
  high percentile of cross-host similarity sits at about 1.0. The earlier rule (99.5th
  percentile + 0.01, capped at 0.995) always hit the cap, and then missed the planted botnet on
  both the demo and the stress set. Cross-host similarities are still reported for reference.
  The default outlier threshold is 0.90, which is close to what `tune` picks on the demo (0.93)
  and on the stress set (0.91).
* **Learning (`detect --learn`).** Sessions that weren't flagged are added to the baseline and
  to host profiles, in time order like the baseline itself, so the baseline follows drift. Flagged sessions are never learned
  automatically, which leaves room for analyst feedback.

## 5. AI analyst

`analyst.py` adds one of two context blocks to the evidence, depending on why the session was
flagged:

* OUTLIER: *"determine WHY this session is so unique: never-before-seen peers and services,
  admin protocols toward new internal hosts, scan patterns, blocked connections, unusual
  outbound volume."*
* CLUSTER: *"determine whether this is a BOT, SCRIPT, worm… versus sanctioned automation; focus
  on lack of variation, precision and order of connections, periodic timing, shared external
  peers."*

The evidence includes the fingerprint, features, nearest-neighbour scores, cluster membership
and the graph edge table: the top (destination, service) edges, with blocked and internal edges
listed first. The system prompt reminds the model that it only has IP-level data.

The output follows a JSON schema with these fields: `summary`, `verdict`,
`risk_factors[{score_modifier, explanation}]`, `risk_score` (the sum of the modifiers),
`attack_techniques` and `recommended_actions`.

* `--analyst heuristic` (default) scores the signals offline.
* `--analyst claude` sends the evidence to Claude with structured output and server-side refusal
  fallback. Requires `pip install anthropic` and credentials (`ant auth login` or
  `ANTHROPIC_API_KEY`). If the SDK is missing, it falls back to the heuristic analyst and records
  the error in the report.

## 6. Deployment notes and limitations

* **Visibility.** The FortiGate only sees traffic that crosses it. Lateral movement inside one
  flat VLAN is invisible. Coverage improves with internal segmentation (server VLANs, east-west
  policies) or with `set log-all-traffic`/implicit-deny logging enabled on the relevant
  policies.
* **Logging.** Enable traffic logging (`set logtraffic all`) on the policies you care about. With
  only "security events" logging, most flows are missing. `logtraffic-start` doubles the volume
  for no benefit; fortiprint only needs session-close logs.
* **IP ≠ identity.** DHCP churn, NAT, VPN pools and VDI break the "source IP = entity"
  assumption. Mitigations: run on stable ranges, or join FSSO/DHCP logs and key on the `user`
  field. The parser already reads `user`; changing the entity key is a single line in
  `sessionize.py`.
* **Window.** Like PLoB, fortiprint focuses on the first 15 minutes after activity resumes. An
  attacker who waits will land in a later session. Set `--window 0` to fingerprint whole
  sessions, at the cost of noisier fingerprints.
* **Scale.** The NumPy store does exact search and is fine into the low millions of
  vector-dimensions × sessions. Swap in `MilvusStore` (same interface) for larger estates.
  `MilvusStore` is untested against a live server. The browser-only Splunk app (section 7)
  keeps its baseline in the analyst's browser memory. Tens of thousands of sessions are
  comfortable there, and about 100k is the practical ceiling.
* **Data handling.** The default embedder and analyst never send data off-box. Choosing
  `openai` or `claude` sends fingerprints, which contain internal IPs, to that provider.

## 7. Browser-only Splunk app

`splunk_app/` runs the same pipeline inside Splunk Web with no server-side code: no custom
search commands, no KV Store, no REST handlers, no Python. The browser runs the engine, the
vector database, detection and the graphs. Splunk does only what it is best at, which is
scanning and aggregating raw events. Usage, and the full table of evaluated options with
verdicts, are in [splunk_app/README.md](splunk_app/README.md).

### Split of work

| Stage | Where | Why |
|---|---|---|
| Sessionise, first 15 min, per-edge aggregates | SPL (`streamstats`, `eventstats`, `stats`) | A baseline week is millions of flows. Splunk Web pages REST results at 50k rows, so only one row per (session, peer, service) is sent. |
| Rebuild `SessionAgg` from rows | Browser (`src/splunk/rows.js`) | Produces exactly what the Python/JS log parser builds, so the rest of the engine is shared. |
| Profiles, fingerprints, 2048-d hashing embedding | Browser worker (`src/engine/`) | Byte-for-byte port of the Python engine, checked by `tests/test_js_parity.py`. |
| Vector database | Browser worker plus IndexedDB (`src/vdb/`) | A sparse exact store (see below). |
| OUTLIER/CLUSTER, tune, heuristic analyst | Browser worker | The same rules as section 4 and the heuristic analyst from section 5. The LLM analyst becomes a *copy prompt* button: the app never calls a model itself. |
| Graph layout (ForceAtlas2), PCA, UMAP | Browser worker | Keeps the page responsive. |
| Rendering | Page: Preact, sigma.js 4 (WebGL2), ECharts 6 | |

The page talks to splunkd only through Splunk Web's own proxy
(`/<locale>/splunkd/__raw/servicesNS/<user>/<app>/search/v2/jobs`), as the signed-in user and
with the `X-Splunk-Form-Key` CSRF header. The SPL is generated from the engine config
(`src/splunk/spl.js`), so the idle gap, window and minimum flow count in Settings change both
the search and the engine together.

### Vector database

fortiprint embeddings are signed feature hashes, which are very sparse: about 40 of 2048
dimensions are non-zero. The app stores them as CSR rows (`Uint16` column ids, `Float32` values)
with columnar metadata and a lazily built inverted index. A query scores only the rows that
share a column with it, which gives **exact** cosine top-k with `==`/`!=` entity filters. That
is the same result the NumPy reference returns. Exactness matters here, because an approximate
index that misses the true nearest neighbour turns a normal session into a false OUTLIER.

The store was measured at 100k vectors derived from the demo baseline. One detect query (top-3
overall plus top-1 within the same host) took 5.3 ms at p50 and 7.0 ms at p95, using about
100 MiB, against 781 MiB for dense float32.

Persistence is a set of generation-switched chunks of at most 8 MiB in IndexedDB, written
atomically per save. The `.fpvdb` bundle export/import is the backup and sharing path, and it
also loads a Python `state/` directory directly.

Third-party browser vector databases were evaluated and rejected:

* **EdgeVec 0.9.0:** the published build has broken save/load and an HNSW-cosine ordering bug.
* **PGlite + pgvector:** about 5.5 MB gzipped, with a 2 GiB heap cap.
* **hnswlib-wasm:** ANN only, and not released since 2023.
* **DuckDB-WASM vss:** experimental, and it loads extensions from a CDN.
* **OPFS-based stores:** need HTTPS.

### Hosting in Splunk Web

The main view is `<view template="pages/splunk_ui_app.html" type="html">`. Splunk's own
template loads `/config` and then `appserver/static/pages/<view>.js` into an empty page, with no
dashboard framework in the way. The engine ships as `.mjs` files for two reasons:

* Splunk Web prepends an i18n preamble to static `.js` files, which breaks ES modules.
* `.mjs` files are served untouched, so the engine can run as a module Web Worker.

If a worker cannot start, the page imports the engine onto its own thread. A Simple XML 1.1
view mounts the same bundle for versions without the template.

The page uses no CDN, `eval`, `blob:` workers, iframes or Splunk-internal JavaScript modules.
That keeps it compatible with a strict `script-src 'self'` CSP and with AppInspect's hotlinking
and static-file checks.

Other options were considered:

* **Dashboard Studio custom visualizations:** these run in a sandboxed iframe whose storage
  origin is undocumented.
* **Legacy Mako templates:** these work only on Enterprise 10.3 and earlier.

### Plain HTTP (the default for Splunk Enterprise)

Splunk Web over HTTP is not a secure context, so several browser features are missing:
`crypto.subtle`, `navigator.storage.persist`/`estimate`, OPFS, Clipboard, and
SharedArrayBuffer. The app avoids all of them:

* The hash is FNV-1a with murmur3 mixing in plain JavaScript.
* Persistence uses IndexedDB.
* Copying falls back to `execCommand`.

IndexedDB still works on HTTP but is *best-effort* there, so the browser may evict it under
storage pressure. The header warns about this, and exported bundles are the backup. Test on a
non-localhost HTTP address, because `http://localhost` *is* a secure context and hides these
differences.

### FortiOS semantics in Splunk

Both parsers and the SPL apply three rules:

* **Action.** The Fortinet add-on rewrites `action` to CIM values: `ip-conn` becomes
  `allowed`, and unknown values are cleared. The FortiOS value survives in `vendor_action`,
  which the SPL reads first. `ip-conn`, a session that got no reply, therefore stays blocked,
  as in the Python parser.
* **Interim and start logs.** FortiOS writes a statistics log (logid 20) every 2 minutes for a
  long-lived session, and an `action=start` log when `logtraffic-start` is enabled. Counting
  those as flows would double count sessions and make every long-lived connection a perfect
  120-second "beacon". The parsers and the SPL keep only the close log.
* **Byte counters.** The add-on can shadow `sentbyte`/`rcvdbyte` with per-interval deltas, so
  the SPL extracts the cumulative counters from `_raw`.

### Exact sliding windows without `streamstats time_window`

The machine-speed fan-out signal needs the largest number of distinct internal peers a session
reached within any 10-second window. The obvious SPL for that is
`streamstats time_window=10s dc(dst) by src`. It is wrong on busy firewalls, because the
window is capped at `max_stream_window` (10,000) events **across all groups**, not per group.

This was measured on Splunk 10.6 with 50,000 flows from 7 sources over 10 seconds, using a
5-second window:

* `time_window` returned 762 peers per source.
* The Python reference returned 1,142–1,143.

The SPL instead merges each peer's flows into covered intervals `[first, last + W]` and takes
the maximum overlap with a cumulative `streamstats sum()` sweep inside `appendpipe`. That
sweep has no window cap. It matched the Python reference exactly on the same data, and on the
demo data it matched with zero field mismatches.

Every other `streamstats` in the search is cumulative per group (`last()`, `sum()`), so none is
affected by the cap.

### Known gaps

* **Wide sweeps.** One scanning session produces one row per peer and service, so very wide
  sweeps inflate the SPL result set. The engine is unaffected, and the graph view caps sessions
  and peers.
* **One baseline per browser profile.** There is no central copy; analysts exchange bundles.

