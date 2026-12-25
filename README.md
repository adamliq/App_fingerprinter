# App_fingerprinter: fortiprint

Fortiprint flags FortiGate traffic sessions that are unlike a baseline (OUTLIER) or
near-identical across source IPs (CLUSTER), and triages each one in five separate parts:
attack assessment, execution, evidence quality, impact and AI involvement. It works from
**FortiGate traffic logs** and uses IP interactions only (IP, port, action, bytes and
timing). Firewall logs alone cannot show impact or AI involvement, an allowed connection is
not a successful logon, a blocked one is not proof of intent, and an IP address is not a
person or device.

It adapts Splunk's PLoB (*Post-Logon Behaviour Fingerprinting and Detection*) to the network.
It cuts traffic into per-source-IP activity sessions (a new one after 30 minutes of
silence, and at least one a day for source IPs that never go quiet) and builds a
fingerprint of each session's first 15 minutes, with the key signals first. Activity that
runs across midnight UTC and began 15 minutes or more before it also gets a new session just
after midnight. It then embeds the fingerprints and hunts for two things:

* **Outliers:** sessions unlike anything in the baseline.
* **Clusters:** near-identical sessions from several source IPs: consistent with
  automation, sanctioned or not; the operator cannot be determined from firewall logs.

Each finding then gets a triage (heuristic, optional LLM). See **[DESIGN.md](DESIGN.md)**
for the full design.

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
[OUTLIER] 10.10.1.23@20261210T084100Z  nn=0.5468
    attack: likely (firewall-only): suspected horizontal scanning, possible lateral movement, possible exfiltration and 1 more pattern (score 10/10) | execution: Likely scripted automation | evidence: good (within FortiPrint's checks)
    impact: Not established by firewall logs. | AI involvement: Unknown; no corroborating evidence.
    - [novelty] Novel services for this host: 3389/tcp
    - [pace] Machine-speed internal fan-out: 88 distinct internal peers within 10s
    - [structure] Horizontal sweep: 88 hosts on 445/tcp, 88 hosts on 3389/tcp
    - [structure] Permitted admin-port fan-out (RDP ports) to 6 internal hosts
    > Likely automated network activity from 10.10.1.23 targeting 104 IPs and 6 services. Attack assessment: likely (firewall-only): suspected horizontal scanning, possible lateral movement, possible exfiltration and 1 more pattern. Evidence: Horizontal sweep: 88 hosts on 445/tcp, 88 hosts on 3389/tcp; Pe…
[OUTLIER+CLUSTER] 10.10.1.40@20261210T030000Z  nn=0.5363 cluster=C1(4 hosts)
    attack: suspected: possible command-and-control and possible new management-service access (score 6/10) | execution: Likely scripted automation | evidence: good (within FortiPrint's checks)
    impact: Not established by firewall logs. | AI involvement: Unknown; no corroborating evidence.
    - [novelty] Novel services for this host: 5985/tcp, 8443/tcp
    - [pace] Metronomic periodic connections: 45.77.12.9 8443/tcp every 60s (cv 0.01 over 12 intervals)
    - [novelty] External peers no host in the baseline has used: 45.77.12.9
    > Likely automated network activity from 10.10.1.40 targeting 4 IPs and 5 services. Attack assessment: suspected: possible command-and-control and possible new management-service access. Evidence: Metronomic periodic connections: 45.77.12.9 8443/tcp every 60s (cv 0.01 over 12 intervals); External peer…
...
[OUTLIER] 10.10.1.15@20261210T160500Z  nn=0.8136
    attack: possible new management-service access (score 3/10) | execution: Consistent with interactive activity | evidence: good (within FortiPrint's checks)
    impact: Not established by firewall logs. | AI involvement: Unknown; no corroborating evidence.
    - [novelty] Novel services for this host: 3389/tcp
    - [novelty] Novel internal peers: 3 (10.10.0.32, 10.10.0.35, 10.10.0.37)
    > Network activity from 10.10.1.15 consistent with interactive use (low certainty), targeting 17 IPs and 6 services. Attack assessment: possible new management-service access. Evidence: New admin service permitted for this source IP: 3389/tcp (RDP port).
```

`detect` exits with status 2 when it finds anomalies, so scripts can act on the result.
Errors exit with status 1, including a refused state or file and a setting out of range (for
example `--session-cap 1000`). The argument parser's own errors (an unknown or missing option,
or a value of the wrong type such as `--idle-gap abc`) also exit with status 2, as anomalies
do, so scripts should check the output too, for example the report written with `--report`,
not only the status.

## Using real FortiGate data

* Input is FortiGate key=value syslog (`type="traffic"`) or a FortiAnalyzer CSV export. Plain or
  `.gz` files both work.
* Use 1 to 4 weeks of history for the baseline, then run `detect` on new logs on a schedule
  (for example every 15 minutes). Add `--learn` to absorb sessions that weren't flagged.
  Sessions the baseline already holds are not added again. If any input was cut with other
  session settings than the baseline's (a JSON export), no session of that run is added.
* `--internal 10.0.0.0/8 --internal 172.20.0.0/16` sets your internal ranges (RFC1918 by
  default). `--idle-gap` and `--window` control sessionization. `--session-cap SECONDS`
  (default 86400; 0 turns it off) starts a new session at each UTC multiple of the cap for a
  source IP that never goes quiet. Activity that runs across such a multiple (midnight UTC by
  default) and began 15 minutes (`--window`) or more before it is split there too.
* `--analyst claude` runs the same five-part triage on Claude
  (`pip install -e .[claude]`, then `ant auth login` or set `ANTHROPIC_API_KEY`). This sends
  the fingerprints, which include internal IPs, to the API.
* `fortiprint show LOG --state state --src 10.1.2.3` prints fingerprints.
  `fortiprint graph LOG --out g.cypher` exports a Neo4j graph.

## Upgrading to 0.4.0

0.4.0 cuts sessions at the session cap and adds new signals, so its fingerprints cannot be
compared with those of older versions.

* `detect`, `tune` and `show --state` refuse a state built by an older version and exit with
  status 1, so a scheduled `detect` fails until you rebuild the state with
  `fortiprint baseline LOGS --state DIR`.
* The rebuild starts from the default settings. Pass the flags you built the old state with
  again (`--internal`, `--idle-gap`, `--window`, `--sources`, `--embedder`), and run
  `tune --apply` again if you used it.
* Session JSON files from an older version (written by `fortiprint export` or by the Splunk
  app's export before 0.4.0) still load in `detect`, `show` and `graph`, with a warning. Their
  sessions were cut without the session cap. In `detect`, every finding of that run then has
  limited evidence quality, and `--learn` adds no session of that run to a baseline built with
  the session cap. `export` and `baseline` refuse them and exit with status 1 unless you pass
  `--session-cap 0`. To use the session cap, export them again from the raw logs.

## Splunk app (browser-only)

[`splunk_app/`](splunk_app/README.md) packages the same detector as a Splunk app with **no
server-side components**. Splunk only runs one SPL search, which sessionises and aggregates the
traffic. The analyst's browser does everything else:

* the fingerprinting and embedding
* the vector database, which persists in IndexedDB
* OUTLIER and CLUSTER detection and threshold tuning
* the triage views (heuristic, with a copyable LLM prompt)
* an interactive WebGL network graph and a PCA/UMAP embedding map

On the demo data it gave exactly the same results as the Python tool when this was checked in
Splunk with 0.3.0 (not yet re-checked in Splunk with 0.4.0).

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
