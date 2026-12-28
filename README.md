# App_fingerprinter: fortiprint

Fortiprint flags FortiGate traffic sessions that are unlike a baseline (OUTLIER) or
near-identical across source IPs (CLUSTER), and triages each one in five separate parts:
attack assessment, execution, evidence quality, impact and AI involvement. It works from
**FortiGate traffic logs** and uses IP interactions only (IP, port, action, bytes and
timing). Firewall logs alone cannot show impact or AI involvement, an allowed connection is
not a successful logon, a blocked one is not proof of intent, and an IP address is not a
person or device.

The attack assessment uses the levels of the framework *Firewall IP-Based Attack
Classification Metrics*: no indication, possible, suspected, likely (firewall-only), or
unknown when the evidence is insufficient. It names the patterns behind the level (for
example "suspected horizontal scanning") and gives a 0–10 score, where 10 is the strongest
firewall-only indication, never a confirmed compromise. Execution is likely scripted,
consistent with interactive activity, or mixed/unknown, with reasons. Evidence quality is
good, limited or poor within FortiPrint's checks. Impact and AI involvement are fixed
sentences, because firewall logs cannot establish them.

It adapts Splunk's PLoB (*Post-Logon Behaviour Fingerprinting and Detection*) to the network.
It cuts traffic into per-source-IP activity sessions (a new one after 30 minutes of
silence) and builds a fingerprint of each session's first 15 minutes, with the key signals
first. With the session cap (on by default), activity that runs across midnight UTC and began
15 minutes or more before it also gets a new session just after midnight, so a source IP that
is never 30 minutes quiet still gets one session a day. It then embeds the fingerprints and
hunts for two things:

* **Outliers:** sessions unlike anything in the baseline.
* **Clusters:** near-identical sessions from several source IPs: consistent with
  automation, sanctioned or not; the operator cannot be determined from firewall logs.

Each finding then gets a triage (heuristic, optional LLM). See **[DESIGN.md](DESIGN.md)**
for the full design.

Around detection, 0.5.0 adds three things that never flag a session and never change what is
flagged:

* **Pattern matches** for every analysed session: the attack-type patterns (scanning, lateral
  movement, command-and-control and others) are looked for in the sessions that were not
  flagged too, and listed as *pattern match, not flagged*, with no level and no score.
* **Campaigns:** flagged sessions linked by a shared CLUSTER, a shared rare external address, the
  same source IP and pattern, or near-identical fingerprints with a shared pattern, in one run
  and, with `--history`, across days.
* **Threat intelligence:** the addresses in the traffic are matched against a built-in list
  (the 209 IP indicators of CISA Sigma rule 261455, low confidence) and your own CSV lists. A
  permitted contact with a listed address adds a *contact with a listed address* pattern to a
  flagged session (at most *possible* on its own), and a listed beacon or upload destination
  can make command-and-control or exfiltration *suspected*. A listing is reputation, not
  behaviour; listed addresses are never contacted.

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
[OUTLIER+CLUSTER] 10.10.1.40@20261210T030000Z  nn=0.5363 cluster=C1(4 source IPs)
    attack: suspected: possible command-and-control and possible new management-service access (score 6/10) | execution: Likely scripted automation | evidence: good (within FortiPrint's checks)
    impact: Not established by firewall logs. | AI involvement: Unknown; no corroborating evidence.
    campaign: R1 (4 source IPs; same CLUSTER C1)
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

--- Patterns (a session counts under each of its patterns) ---
  horizontal scanning (T1046, at most suspected): 1 flagged; 1 source IP
  lateral movement (T1021, at most possible): 1 flagged; 1 source IP
  new management-service access (routine; no ATT&CK technique, at most possible): 6 flagged; 6 source IPs
  command-and-control (T1071, at most possible): 4 flagged; 4 source IPs
  exfiltration (T1048/T1041, at most possible): 1 flagged; 1 source IP

--- Campaigns in this run ---
  R1  4 source IPs, 4 sessions, 2026-12-10: same CLUSTER C1; shared 45.77.12.9

--- Threat intel ---
Lists: CISA ARTEX c261455@81000ccfe0d9 (209, low confidence)
Matched over: all 47,521 parsed flows
Source IPs with permitted contacts to listed addresses: 0 (0 flagged above); attempted only: 0; listed source IPs: 0; inbound: 0 addresses; common, not counted: 0 addresses
Learned sessions with a listed contact: 0
```

No session that was not flagged matches a pattern on the demo day, and no demo address is on
the CISA list. With your own list naming the CLUSTER's beacon destination, for example a file
`intel.csv` holding the lines `ip,threat_key,weight` and `45.77.12.9,feed-a,80`,
`fortiprint detect sample_data/live.log --state state --intel-csv intel.csv` lifts the four
CLUSTER hosts from suspected (6/10) to likely (firewall-only) (8/10), names the listing in each
of them, and lists the contacts:

```
[OUTLIER+CLUSTER] 10.10.1.40@20261210T030000Z  nn=0.5363 cluster=C1(4 source IPs)
    attack: likely (firewall-only): suspected command-and-control and possible new management-service access (score 8/10) | execution: Likely scripted automation | evidence: good (within FortiPrint's checks)
    impact: Not established by firewall logs. | AI involvement: Unknown; no corroborating evidence.
    intel: contacted 45.77.12.9 (intel.csv feed-a, weight 80; permitted, 13 flows, 1MB received)
    campaign: R1 (4 source IPs; same CLUSTER C1)
...
--- Threat intel ---
Lists: CISA ARTEX c261455@81000ccfe0d9 (209, low confidence); intel.csv: 1 used
Matched over: all 47,521 parsed flows
Source IPs with permitted contacts to listed addresses: 4 (4 flagged above); attempted only: 0; listed source IPs: 0; inbound: 0 addresses; common, not counted: 0 addresses
Learned sessions with a listed contact: 0
  10.10.1.40 -> 45.77.12.9  permitted  13 flows, 0 blocked  2026-12-10 03:00-03:12 UTC  analysed+whole load  [feed-a]
  ...
```

The same address on the built-in list (low confidence) would leave them suspected (6/10).

`detect` exits with status 2 when it finds anomalies, so scripts can act on the result.
Errors exit with status 1, including a refused state or file and a setting out of range (for
example `fortiprint baseline LOGS --state DIR --session-cap 1000`, or
`fortiprint detect LOGS --state DIR --outlier-threshold 5`: thresholds run from -1 to 1).
`tune` takes `--outlier-pct` from 0 to 50 and `--margin` from 0 to 0.5, as the app's fields do,
and `tune --apply` does not store a suggested threshold outside -1 to 1. The argument parser's own errors (an unknown or missing option,
or a value of the wrong type such as `--idle-gap abc`) also exit with status 2, as anomalies
do, so scripts should check the output too, for example the report written with `--report`,
not only the status.

## Using real FortiGate data

* Input is FortiGate key=value syslog (`type="traffic"`) or a FortiAnalyzer CSV export. Plain or
  `.gz` files both work. A file whose name ends in `.json` (in any case), or whose text starts
  with `{` or `[`, is read as a sessions file (`fortiprint export`), as the Splunk app reads it.
* Use 1 to 4 weeks of history for the baseline, then run `detect` on new logs on a schedule
  (for example every 15 minutes). Add `--learn` to absorb sessions that weren't flagged.
  Sessions the baseline already holds are not added again. If any input was cut with other
  session settings than the baseline's (a JSON export), no session of that run is added.
* `--internal 10.0.0.0/8 --internal 172.20.0.0/16` sets your internal ranges (RFC1918 by
  default). `--idle-gap` and `--window` control sessionization. `--session-cap SECONDS`
  (default 86400; 0 turns it off) splits activity that runs across a UTC multiple of the cap
  (midnight UTC by default) and began 15 minutes (`--window`) or more before it: a new session
  starts at its first flow at or after the multiple. A source IP that is never quiet for
  `--idle-gap` therefore gets one session per cap period.
* With the session cap on, sessions that start less than `--idle-gap` after a multiple of the
  cap (00:00:00–00:29:59 UTC by default) are **cap-boundary sessions**. Most are activity the cap cut
  at midnight, not a real start, and they resemble each other less than other sessions do; a
  session that really begins in that interval is one too. `tune` computes the outlier
  threshold from the other baseline sessions and suggests a separate
  `cap_outlier_threshold` from the baseline's cap-boundary sessions when it has at least 50 of
  them (else none, with the reason in `cap_outlier_note`). `tune --apply` sets both, clearing
  the second when there is no suggestion. `detect` compares a cap-boundary session with
  `cap_outlier_threshold` when it is set, else with the outlier threshold; every session is
  still scored and can be flagged. Whether a session is a cap-boundary session depends on the
  settings its own input was cut with: a session from an older version's JSON file (cut
  without the cap) never is, whatever is loaded with it. `--cap-outlier-threshold` overrides it for one run, and the
  report marks cap-boundary findings with `"cap_boundary": true`.
* Measured with the Splunk app's engine (engine_bench) on one live day of each stress set, with
  the thresholds its Auto-tune suggested applied: sessions that start in the first 120 s after
  midnight were flagged 2 of 395 times on the 2,500-host set (5 of 395 before the cap-boundary
  threshold) and 2 of 3,091 times on the 20,000-host set (43 of 3,091 before). (On the
  2,500-host baseline `fortiprint tune` suggests 0.9074 instead of 0.9062 for the other sessions
  and the same 0.8565 for cap-boundary sessions. It was not run on the 20,000-host set.) Without
  tuned thresholds nothing changes (10 of 395 at the default 0.90), so run `tune --apply`. The
  cap-boundary threshold is more lenient than the outlier threshold, and no planted attack
  started just after midnight, so that case is untested. See [DESIGN.md](DESIGN.md#4-detection)
  and the [stress report](splunk_app/stress/README.md).
* `--analyst claude` runs the same five-part triage on Claude
  (`pip install -e .[claude]`, then `ant auth login` or set `ANTHROPIC_API_KEY`). This sends
  the fingerprints, which include internal IPs, to the API.
* `fortiprint show LOG --state state --src 10.1.2.3` prints fingerprints.
  `fortiprint graph LOG --out g.cypher` exports a Neo4j graph.

### Threat intelligence, patterns and campaigns (0.5.0)

* **Threat intel in `detect`.** The built-in list (the 209 IP indicators of CISA Sigma rule
  261455 r1v1, ids `c261455:87` to `c261455:295`, low confidence, 4 of them shared egress
  addresses that never score) is on by default; `--no-intel` turns it off for one run.
  `--intel-csv FILE` (repeatable) adds a list of your own: a CSV with an `ip` column and the
  optional columns `threat_key`, `description`, `weight` (0–100), `time` (epoch seconds) and
  `disabled`; other columns are ignored. `--intel-max-age-days N` leaves out rows whose `time`
  is more than N days old. Every parsed flow is matched, not only the analysed sessions, and
  the listed addresses are never contacted. The output gains an `intel:` line per listed
  contact of a flagged session and a *Threat intel* section (lists used, what was matched,
  counts, one line per contact), and the report's `intel` object holds the same.
  `fortiprint intel list` prints the built-in table (id, address, shared or not), and
  `fortiprint intel show c261455:142` one indicator. The common-address rule, the range guard
  and the effect on the triage are those of the Splunk app (its user guide, *Threat
  intelligence*).
* **Patterns.** `detect` prints a *Patterns* section, and the report's `pattern_matches` lists
  the sessions that match a pattern but were not flagged (no level, no score; `approved` is
  fixed at detection). `fortiprint patterns REPORT` prints the same summary from a saved
  report, `--pattern KEY` (for example `command_and_control`) the sessions with that pattern,
  and `--json` either as JSON. `fortiprint catalogue` lists what FortiPrint looks for and what
  traffic logs cannot show; `--markdown` prints it as [docs/CATALOGUE.md](docs/CATALOGUE.md).
* **Campaigns.** `detect` prints the run's campaigns (R1, R2, …) and a `campaign:` line per
  member. With `--history` it also keeps the flagged sessions in `STATE/campaigns.json` (with a
  `campaigns.lock` beside it while it writes) and links them across days into campaigns K0001,
  K0002, …. The history keeps the state's `campaign_history_days` (30 by default) of data
  time and at most 10,000 flagged sessions. `fortiprint campaigns --state DIR` lists them,
  `--id K0001` shows one with its sessions and why they link, and `--json` prints JSON. A
  history file that cannot be read is moved aside as `campaigns.json.unreadable-<UTC time>`
  and a new one is started; one written by a newer version is left as it is. Without
  `--history`, `detect` writes no history file. On the demo data,
  `fortiprint campaigns --state state` prints:

  ```
  --- Campaign history (state/campaigns.json, 1 data day) ---
    K0001  4 source IPs over 1 day (2026-12-10): shared 45.77.12.9; same CLUSTER
  6 flagged sessions held; 0 approved sessions left out; 1 campaign.
  ```
* **Inbound test data.** `fortiprint synth --out DIR --inbound` (and `node stress/gen.mjs …
  --inbound` in `splunk_app/`) also writes traffic from external source IPs: clients of a
  published service on the baseline days, and on the live day two scanners, a
  brute-force-like burst, and returning and new clients (`truth.json`). It is
  analysed only with `--sources all`. Without the option the logs are byte for byte as before.
  On the demo with `--sources all` for baseline and live, the 96 live sessions give 9
  anomalies: the 6 internal ones above and 3 external (the two scanners *suspected horizontal
  scanning*, the burst *unknown* with no pattern).
* **Developers:** `python -m fortiprint.intel compile` rebuilds the built-in table from the
  vendored rule (`rules/sigma/cisa/261455/`; needs PyYAML, in the `dev` extra), `check`
  verifies the rule's sha256, that a recompile is byte-identical to both committed outputs and
  that the ids are unchanged, and `list` prints the table. The Splunk app stores the table in a
  reversible text encoding so that its package holds no listed address in plain text; that is
  packaging hygiene, not a security control. See NOTICE for the attribution.

## What changed in 0.5.1

The Splunk app's *Network graph* gains a filter and **Save image (PNG)**:

* **Filter:** show or hide normal, OUTLIER and CLUSTER sessions, and internal and external
  peers; show only peers listed by threat intel; set a minimum number of flows on a
  connection; or type a service (`3389/tcp`), a port (`443`) or a protocol (`udp`). It hides
  what fails and keeps the layout, the zoom and the labels in place. A line under the graph
  says how much is shown of the whole.
* **Save image (PNG):** the graph as shown (zoom, filter, pinned node) as a PNG file 1920,
  3840 (4K, the default) or 7680 (8K) pixels wide. It is drawn again at that resolution, not
  scaled up from the screen, and has the key and a caption at the bottom: the scope, the
  counts shown, the filter, and the times of the run and of the image.

Nothing else changed: the engines, the stored formats and the Splunk searches are those of
0.5.0, so nothing needs rebuilding. A Splunk lookup as a threat-intel source moves to 0.5.2.
The list is in the user guide's
[release notes](splunk_app/fortiprint/README.md#release-notes).

## What changed in 0.5.0

* **Pattern matches for every session**, campaigns in a run and across days, and threat-intel
  matching against the built-in CISA ARTEX list and your own lists (above). Only OUTLIER and
  CLUSTER flag a session, so the same sessions are flagged as in 0.4.1 and the false-positive
  rates are unchanged.
* **Triage:** a new pattern, *contact with a listed address* (at most *possible* alone, never a
  second pattern), and a listed beacon or upload destination lifts command-and-control or
  exfiltration to *suspected* for that session; with your own list that can make it *likely
  (firewall-only)*, with the low-confidence built-in list never. AI involvement stays unknown.
  Learning is unchanged; the run counts the learned sessions with a listed contact.
* **New commands and options:** `detect --history`, `--no-intel`, `--intel-csv`,
  `--intel-max-age-days`; `campaigns`, `patterns`, `catalogue`, `intel list`, `intel show`;
  `synth --inbound`; `python -m fortiprint.intel` for developers.
* **Splunk app:** the *Patterns*, *Campaigns* and *Threat IPs* tabs, a contacts search over
  the whole loaded range, your indicators and an ignore list in *Settings*, and threat-intel
  marks on *Anomalies*, *Destinations*, the *Network graph* and the session panel. A Splunk
  lookup as a threat-intel source (CSV, KV store or Enterprise Security `ip_intel`) is planned
  for 0.5.2. The list is in the user guide's
  [release notes](splunk_app/fortiprint/README.md#release-notes).
* **Nothing needs rebuilding:** the fingerprint, the sessions and the stored formats (format 2)
  are unchanged. A report or run made before 0.5.0 has no pattern matches of unflagged
  sessions, no threat intel and no campaigns; run `detect` again (or re-score in the app) to
  get them.

## What changed in 0.4.1

Display fixes in the Splunk app: one-session bars on the similarity histograms, the Anomalies
table's width with a session open, the cap-boundary threshold field's hint, the labels of the
Sessions over time chart and the Network graph, the session panel's Connections columns, and
the Network graph's Fit button. The engines, the stored formats and the
Splunk search are unchanged, so nothing needs rebuilding: what 0.4.0 stored loads as it is. The
list is in the user guide's [release notes](splunk_app/fortiprint/README.md#release-notes).

## What changed in 0.4.0

* **Triage in five parts** with the framework's levels (above), in place of one verdict and
  one score. OUTLIER, CLUSTER and similarity no longer raise the attack score: they are context
  and execution evidence. ATT&CK labels are marked *possible*. The optional LLM analyst asks
  for the same five parts.
* **Signals.** New: repeated blocked attempts, blocked admin-port attempts, broad discovery,
  and repeated permitted connections to authentication ports. Admin-port fan-out counts only
  destinations with a permitted connection, a beacon needs a permitted connection, and the
  high blocked share leaves out connections that other signals already explain.
* **Session cap** (`--session-cap`, default 24 h), described above and in
  [DESIGN.md](DESIGN.md#sessions-and-the-session-cap). On the 2,500-host stress set it adds
  about one session per always-on source IP per day: about 12 % more sessions on each day after the
  first.
* **Cap-boundary threshold** for sessions that start just after a cap boundary (above).
* **Format version 2** for states, baselines, bundles and runs: older ones must be rebuilt
  (below).
* **Settings are checked.** A setting out of range is an error (status 1), also a threshold
  given to `detect` (`--outlier-threshold`, `--cluster-threshold`, `--cap-outlier-threshold`,
  each from -1 to 1) and `tune`'s `--outlier-pct` (0 to 50) and `--margin` (0 to 0.5).
* **Splunk app:** a *Destinations* tab, analyst labels and notes with *accept as normal*,
  approved sources and asset roles (findings stay scored), a session-cap search whose memory
  peak is close to that of the search without the cap, and settings, labels and notes that
  several browser tabs no longer overwrite. The full list is in the user guide's
  [release notes](splunk_app/fortiprint/README.md#release-notes).

## Upgrading to 0.4.0

0.4.0 cuts sessions at the session cap and adds new signals, so its fingerprints cannot be
compared with those of older versions.

* `detect`, `tune` and `show --state` refuse a state built by an older version and exit with
  status 1, so a scheduled `detect` fails until you rebuild the state with
  `fortiprint baseline LOGS --state DIR`.
* The rebuild starts from the default settings. Pass the flags you built the old state with
  again (`--internal`, `--idle-gap`, `--window`, `--sources`, `--embedder`), and run
  `tune --apply` again if you used it. `--internal` takes a CIDR range such as `10.0.0.0/8`
  (or one address); a netmask form such as `10.0.0.0/255.0.0.0` is now refused, as the Splunk
  app refuses it.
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
* the Patterns, Campaigns and Threat IPs tabs and the threat-intel matching (the built-in list
  is bundled with the app; nothing is fetched)
* an interactive WebGL network graph and a PCA/UMAP embedding map

On the demo data, checked in Splunk with 0.4.0, it gives the same anomalies as the Python
tool, in the same order and with the same levels and scores. Session times differ only by
Splunk's rounding to microseconds (at most 7.15e-7 s).

```bash
cd splunk_app && npm ci --ignore-scripts && npm test
npm run package   # dist/fortiprint-<version>.spl; install via Apps > Manage Apps > Install app from file
```

Then point the `fortiprint_traffic` macro at your FortiGate index. The user guide,
[splunk_app/fortiprint/README.md](splunk_app/fortiprint/README.md), ships with the app and has
the setup, the thresholds, sizing and the release notes. See
[splunk_app/README.md](splunk_app/README.md) for development, storage notes, and the
browser-only libraries that were evaluated, with the reasons for each choice.
[splunk_app/stress/README.md](splunk_app/stress/README.md) has the scale test, which ran millions
of events per day through a real Splunk instance and a headless browser, with the measured results
and the sizing advice that came from it.

The browser keeps each Splunk user's data in a database of its own, kept apart from the
others by name only, so a shared browser profile is not access control.

## Limits of 0.5.0

* FortiPrint reads FortiGate traffic logs only. It does not classify connection outcomes (a
  timeout or reset counts as permitted), read session duration or packet counts, scope source
  IPs by device or VDOM, or correlate IPS, identity or asset data. Threat intelligence is
  matched against IP addresses only: the domains, hashes and command lines of the CISA rule are
  not in traffic logs. A time-of-day token in the fingerprint was planned and not done.
* A listing is reputation, not behaviour. The built-in list has no per-entry dates; listed
  cloud and VPS addresses may have been reassigned since.
* The Splunk app's contacts search was measured on raw events only. Inbound contacts, the CIM
  data model and accelerated `tstats` contact searches were not measured in Splunk (the local
  test indexes hold no traffic from external sources, and no CIM add-on is installed); they are
  unit-tested. With `tstats`, IPv6 indicators are matched in analysed sessions only.
* A host logged in two spellings of one address (for example an IPv6 address in upper case
  one day and lower case the next) can read *new* against the baseline, or *not listed* on its
  second row, in the app's *Threat IPs*.
* The similar-sessions campaign link (0.95), the common-address rule and the campaign address
  guard are not tuned on real logs: the test data repeats the same attack every day.
  *Permitted flows after a block* is not measured on real logs; it is shown, never scored.
* A Splunk lookup as a threat-intel source and the Enterprise Security `ip_intel` preset are
  planned for 0.5.2.
* The cap-boundary threshold was never tested on an attack that starts just after midnight
  (see above).
* States, baselines and bundles from 0.3.0 or earlier must be rebuilt.
* The Splunk app's CIM data model and accelerated `tstats` sources were not re-measured with
  0.4.0 (the test CIM app was removed): their figures in the stress report are from 0.3.0.
* Splunk AppInspect has not been run on the package. `npm run check` in `splunk_app/` is a
  heuristic check in its style and does not replace it.

## Tests

```bash
pip install -e .[dev] && pytest -q          # Python engine + JS parity (needs node)
cd splunk_app && npm ci --ignore-scripts && npm test   # browser engine, vector DB, worker host, UI
```
