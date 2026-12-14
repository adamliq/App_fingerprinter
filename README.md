# App_fingerprinter: fortiprint

Fortiprint flags sessions that may come from compromised hosts or stolen credentials. It works
from **FortiGate traffic logs** and uses IP interactions only (IP, port, action, bytes and
timing).

It adapts Splunk's PLoB (*Post-Logon Behaviour Fingerprinting and Detection*) to the network.
It cuts traffic into per-host activity sessions and builds a fingerprint of each session's first
15 minutes, with the key signals first. It then embeds the fingerprints and hunts for two
things:

* **Outliers:** sessions unlike anything in the baseline.
* **Clusters:** near-identical sessions coming from several hosts, which suggests automation.

Each finding then gets a context-aware AI triage. See **[DESIGN.md](DESIGN.md)** for the full
design.

## Quick start

```bash
pip install -e .                    # numpy only; add [claude] for the Claude analyst
fortiprint synth --out sample_data  # demo logs: 10 normal days + 1 live day with 3 planted scenarios

fortiprint baseline sample_data/baseline.log --state state
fortiprint tune --state state --apply           # optional: thresholds from the baseline's own distribution
fortiprint detect sample_data/live.log --state state --report live.report.json
```

Expected result on the demo data (90 live sessions, no false positives):

```
[OUTLIER+CLUSTER] 10.10.1.40@20261210T030000Z  nn=0.5363 cluster=C1(4 hosts)  risk=10/10 LIKELY_MALICIOUS
    - [novelty] Novel services for this host: 5985/tcp, 8443/tcp
    - [pace] Metronomic periodic connections: 45.77.12.9 8443/tcp every 60s (cv 0.01)
...
[OUTLIER] 10.10.1.23@20261210T084100Z  nn=0.5633  risk=10/10 LIKELY_MALICIOUS
    - [novelty] Novel services for this host: 3389/tcp
    - [pace] Machine-speed internal fan-out: 88 distinct internal peers within 10s
    - [structure] Horizontal sweep: 88 hosts on 445/tcp, 88 hosts on 3389/tcp
...
[OUTLIER] 10.10.1.15@20261210T160500Z  nn=0.8136  risk=5/10 SUSPICIOUS
    - [novelty] Novel services for this host: 3389/tcp
    - [novelty] Novel internal peers: 3 (10.10.0.32, 10.10.0.35, 10.10.0.37)
```

`detect` exits with status 2 when it finds anomalies, so scripts can act on the result.

## Using real FortiGate data

* Input is FortiGate key=value syslog (`type="traffic"`) or a FortiAnalyzer CSV export. Plain or
  `.gz` files both work.
* Use 1 to 4 weeks of history for the baseline, then run `detect` on new logs on a schedule
  (for example every 15 minutes). Add `--learn` to absorb sessions that weren't flagged.
* `--internal 10.0.0.0/8 --internal 172.20.0.0/16` sets your internal ranges (RFC1918 by
  default). `--idle-gap` and `--window` control sessionization.
* `--analyst claude` runs the triage on Claude (`pip install -e .[claude]`, then
  `ant auth login` or set `ANTHROPIC_API_KEY`). This sends the fingerprints, which include
  internal IPs, to the API.
* `fortiprint show LOG --state state --src 10.1.2.3` prints fingerprints.
  `fortiprint graph LOG --out g.cypher` exports a Neo4j graph.

## Splunk app (browser-only)

[`splunk_app/`](splunk_app/README.md) packages the same detector as a Splunk app with **no
server-side components**. Splunk only runs one SPL search, which sessionises and aggregates the
traffic. The analyst's browser does everything else:

* the fingerprinting and embedding
* the vector database, which persists in IndexedDB
* OUTLIER and CLUSTER detection and threshold tuning
* the triage views
* an interactive WebGL network graph and a PCA/UMAP embedding map

On the demo data it produces exactly the same results as the Python tool.

```bash
cd splunk_app && npm ci --ignore-scripts && npm test && npm run build
tar czf ../fortiprint.tgz fortiprint   # install via Apps > Manage Apps > Install app from file
```

Then point the `fortiprint_traffic` macro at your FortiGate index. See
[splunk_app/README.md](splunk_app/README.md) for usage, storage notes, and the browser-only
libraries that were evaluated, with the reasons for each choice.
[splunk_app/stress/README.md](splunk_app/stress/README.md) has the scale test, which ran millions
of events per day through a real Splunk instance and a headless browser, with the measured results
and the sizing advice that came from it.

## Tests

```bash
pip install -e .[dev] && pytest -q          # Python engine + JS parity (needs node)
cd splunk_app && npm test                   # browser engine, vector DB, worker host
```
