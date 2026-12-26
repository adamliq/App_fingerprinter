# fortiprint: design

Fortiprint applies the PLoB approach (*Post-Logon Behaviour Fingerprinting and Detection*,
Splunk, Aug 2025) to **FortiGate traffic logs**. It uses only IP-level metadata: source and
destination IP, port and protocol, firewall action, byte counts and timing. It needs no
endpoint telemetry, usernames or payloads.

PLoB looks at Windows 4624/4688 events: who logged on and which processes they ran. Fortiprint
asks the same question with network data: **once a source IP becomes active, what does it talk
to, how fast, and in what shape?**

## 1. Pipeline

```
FortiGate syslog / FAZ CSV
        │  parser.py         key=value or CSV → Flow(ts, srcip, dstip, dstport, proto, action, bytes…)
        ▼
  sessionize.py              per source IP: a new session starts after idle_gap (30 min) of silence,
        │                    or at the first flow at or after each multiple of session_cap (24 h, UTC)
        │                    that is at least `window` into the activity; analyse only the first
        │                    `window` seconds (15 min)
        ▼
  graph.py                   Host ─STARTED→ Session ─CONNECTED{service, flows, bytes, blocked}→ Peer
        │                    (in memory; exported to Neo4j as Cypher)
        ▼
  baseline.py                per-source-IP history (peers, services, subnets) + global peer popularity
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
  analyst.py                 triage (heuristic, optional LLM): five separate parts;
                             heuristic offline | Claude (JSON-schema output)
```

### Sessions and the session cap

An *activity* is a run of one source IP's flows with no gap longer than `idle_gap`. A session
starts at an activity's first flow. With `session_cap` C > 0, a new session also starts at the
first flow at or after each multiple G of C (UTC) for which G − A ≥ `window`, where A is the
activity's start. `session_cap = 0` gives the sessions of 0.3.0.

* **Why.** Before 0.4.0 a source IP that was never 30 minutes quiet had one endless session,
  of which only the first 15 minutes were fingerprinted, and none at all in a time-sliced
  Splunk load, which leaves out sessions that started before its range.
* **Why a fixed UTC grid**, and not "split a session once it is longer than the cap". A split
  point that depends on where the activity began can lie any distance back, so a time slice
  could only find it by reading back a whole cap. With fixed clock times a slice needs extra
  look-back only near a grid point, the SPL needs no recursion, and the sessions of every
  always-on source IP start just after 00:00 UTC, so they can be compared across days.
* **Why the window condition** (G − A ≥ `window`). An activity that starts shortly before a
  grid point, such as a morning logon just before midnight UTC east of UTC, keeps its first
  window in one session. The price is a longer look-back next to a grid point: a slice reads
  from `window` + `idle_gap` before it (45 minutes at the defaults), so up to 75 minutes back
  for a slice that starts less than `idle_gap` after it (`lookFrom` in `host.js`). In Splunk a
  two-day load cut into slices (2026-11-03 to 11-05) gave the same sessions as one search that
  started a day earlier (2026-11-02 to 11-05), compared over the two sliced days (7,546
  sessions, 0 differing, also with 500,000-event slices; `sliced_vs_single_cap_040.json`).
* **Cost.** On the 2,500-host stress set the cap adds about one session per always-on source
  IP per day: about 12 % more sessions on each day after the first. A range's first day gets no
  split, so the 5-day baseline has 9.4 % more (18,856 sessions, against 17,232 with 0.3.0).
  The memory of the search is in section 7.
* **Cap-boundary sessions.** A session the cap starts is a window into activity already
  running, not its start. Such sessions resemble each other less, so they can have their own
  OUTLIER threshold (section 4).
* **Format version 2.** The cap and the new signals change sessions and fingerprints, so
  0.4.0 writes format version 2 into states, baselines, bundles and runs, and refuses an
  older state, baseline or bundle for detection: a baseline from 0.3.0 must be rebuilt.

## 2. How PLoB concepts map to network data

| PLoB (Windows)                     | fortiprint (FortiGate)                                              |
|-----------------------------------|----------------------------------------------------------------------|
| User + host identity              | Source IP                                                            |
| Logon event 4624                  | Source IP becomes active after `idle_gap` seconds of silence         |
| Process tree (4688)               | Fan-out of (destination, service) edges                              |
| Novel command line for this user  | Service, internal peer or subnet this source IP has never used; external peer no baseline source IP has used |
| Rapid execution (mean delta)      | Machine-speed internal fan-out bursts; metronomic beacons            |
| Many child processes              | Horizontal sweeps, vertical scans, broad discovery, permitted and blocked admin-port fan-out, repeated blocked attempts, high blocked share, lopsided uploads |
| Neo4j graph                       | `graph.py` (Cypher export)                                           |
| text-embedding-3-large + Milvus   | Pluggable embedder and store; the default runs fully offline         |
| Outlier < 0.92 / Cluster > 0.99   | Same two rules; thresholds depend on the embedder (`fortiprint tune`) |
| Context-specific analyst prompt   | Triage (heuristic, optional LLM): the prompt changes with the anomaly type; five-part JSON output |
| (no PLoB equivalent)              | `session_cap`: a new session at each multiple of the cap (UTC) for activity that began at least `window` before it, so a source IP that never pauses for `idle_gap` still gets one session per cap period |

## 3. The fingerprint: signals first

The main lesson in the blog post: a plain activity summary makes a malicious session look like
any other session that uses the same common services. Each fingerprint therefore starts with
**Key Signals**, then gives the summary:

```
Key Signals: Novel services for this host: 3389/tcp | Machine-speed internal fan-out: 88 distinct
internal peers within 10s | Horizontal sweep: 88 hosts on 445/tcp, 88 hosts on 3389/tcp | Permitted
admin-port fan-out (RDP ports) to 6 internal hosts | Lopsided outbound transfer: 760MB to
185.220.101.47 | ... Session Summary: Host 10.10.1.23 active from 2026-12-10 08:41 UTC for 592s.
234 flows to 104 peers (88 internal, 16 external), 6 services: 3389/tcp x94, 445/tcp x91, ...
```

| Pillar    | Signal                    | Rule (defaults in `config.py`) |
|-----------|---------------------------|--------------------------------|
| Novelty   | `novel_service`           | Service with at least one *permitted* flow (a timeout or reset counts as permitted) never used by this source IP (severity 3 if it is an admin port) |
| Novelty   | `novel_internal_peer` / `_subnet` | Internal host or /24 never contacted before |
| Novelty   | `rare_external_peer`      | External IP this source IP had no permitted traffic to in the baseline, and that fewer than `rare_peer_max_sources` other baseline source IPs had permitted traffic to (default 1: none; 0 turns the signal off); the session needs at least one permitted flow to it and ≥3 flows or >1 MB in all |
| Pace      | `machine_speed_fanout`    | ≥20 distinct *internal* peers within 10 s (browsers fan out externally, scanners internally) |
| Pace      | `periodic_beacon`         | ≥6 flows, at least one *permitted*, to a peer **new to this source IP**, interval ≥5 s, CV ≤0.10 over ≥5 intervals; with the 15-minute window the longest detectable period is 180 s |
| Pace      | `persistent_retry`        | ≥ `retry_min_flows` (6) flows to one destination and service, every one blocked |
| Structure | `horizontal_sweep`        | ≥15 hosts on one non-web service |
| Structure | `vertical_scan`           | ≥15 services (port/protocol, ICMP included) on one host |
| Structure | `broad_discovery`         | No sweep or vertical scan, but ≥ `broad_hosts` (10) internal hosts each contacted on ≥ `broad_services` (5) non-web services |
| Structure | `lateral_admin_fanout`    | Permitted SMB/RDP/WinRM/SSH/… ports to ≥5 internal hosts this source IP has not used them on before; edges of a sweep, scan or broad discovery count only with ≥2 permitted flows |
| Structure | `blocked_admin_fanout`    | Admin ports to ≥5 internal hosts with every flow blocked, not part of a sweep, scan or broad discovery |
| Structure | `auth_service_repeat`     | ≥ `auth_repeat_flows` (20) permitted flows to an authentication port (SSH, RDP, SMB, Kerberos, LDAP, LDAPS, WinRM) on a destination this source IP has not used it on before |
| Structure | `high_deny_ratio`         | ≥30 % blocked among the flows no sweep, scan, broad discovery, blocked admin attempts or repeated retries explain (from 10 flows) |
| Structure | `large_upload`            | ≥100 MB to an external peer with sent/received ≥10× |

Blocked means the firewall action was deny, drop, reject or blocked; on raw and data-model
events also ip-conn (no reply); on accelerated summaries the data model's blocked (policy
denies and UTM blocks). A blocked count is not a count of policy denies.

A port suggests a service; it does not establish it.

Novelty against a source IP's own history (`novel_service`, `novel_internal_peer` and
`_subnet`) is only judged once it has `min_history` (3) sessions. Before that it gets a weak
`new_host` signal. `rare_external_peer` is judged from the first session, because it mainly
compares with the other source IPs. Fully blocked edges never enter a source IP's history, so it doesn't
"learn" its own failed scans. A flow that timed out or was reset is *permitted* in FortiGate's
log (the policy allowed it), so it is learned.

**Baseline sessions are fingerprinted in time order**, each against the source IP's history
*before* it, exactly as live sessions are (`fingerprint_in_order`). The baseline therefore
contains ordinary novelty, such as a source IP's first print job or first visit to an app
server, and a live session with the same kind of novelty finds a neighbour. Fingerprinting the
baseline against the source IPs' *final* profiles would strip every novelty token from it. On
the 2,500-host stress set that flagged 12% of a live day's benign sessions, against 1.6% in
time order, while every planted attack still ranked below all benign sessions (measured with
the fingerprints of 0.3.0 and earlier, before the session cap;
[splunk_app/stress/README.md](splunk_app/stress/README.md#3-detection-quality-at-scale)).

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
  (any source IP). If the cosine similarity is below `outlier_threshold`, nothing like this
  session has been seen before. Fortiprint also reports `own_history_score` (the best match
  within the source IP's own past), so the analyst can tell "new for everyone" apart from "new
  for this source IP".

  **Cap-boundary sessions.** With a session cap C > 0, a session is a cap-boundary session when
  `start − floor(start / C) · C < idle_gap` (`cap_boundary` in `engine.py`, `capBoundary` in
  `detect.js`), with the cap and idle gap the sessions were *cut* with: each session's own
  input file's session settings (a run's for a re-score), and the baseline's own for its
  sessions. Inputs cut in different ways keep their own: a session from a 0.3.0 file (cut
  without the cap) is never a cap-boundary session, whatever is loaded with it. A session the cap started
  always starts there, because its activity's previous flow was before the boundary and at most
  `idle_gap` earlier; a session that really begins in that interval is one too. Such a window
  is a snapshot of activity already running, not its start, so these sessions resemble each
  other less. When `cap_outlier_threshold` is set, a cap-boundary session is an OUTLIER below
  it instead of below `outlier_threshold`; when it is empty (the default) nothing changes.
  Nothing is suppressed, clusters are unchanged, and with the cap off there are no
  cap-boundary sessions. Reports carry `thresholds.cap_outlier` and mark each cap-boundary
  finding with `cap_boundary: true`. With the 24 h cap and the default idle gap the interval is
  00:00:00–00:29:59 UTC; with a 4, 6, 8 or 12 h cap it follows each multiple of the cap
  (00:00, 04:00, 08:00 and so on for 4 h).

  Measured with the browser engine (engine_bench) on one live day of each stress set, with the
  thresholds its tune suggested applied ([stress README](splunk_app/stress/README.md)): sessions
  that start in the first 120 s after midnight were flagged 2 of 395 times on the 2,500-host
  set (5 of 395 before this threshold existed) and 2 of 3,091 times on the 20,000-host set (43
  of 3,091 before). One day is little
  evidence: the two 2,500-host rates overlap statistically (95 % intervals of about 0.06–1.8 %
  and 0.4–2.9 %), so the 20,000-host result is the stronger one. Without tuned thresholds
  nothing changes (10 of 395 flagged at the default 0.90): the threshold needs `tune --apply`,
  or Auto-tune and Apply in the app. Known cost: the cap-boundary threshold is more lenient
  (0.8565 against 0.9062 on the 2,500-host set, 0.9033 against 0.9378 on the 20,000-host set),
  and in both sets only servers and IoT devices start sessions in that interval and no planted
  attack does. So it was never tested on an attack that starts just after midnight.
* **Cluster hunt.** PLoB flags sessions with similarity > 0.99. On a network, a single machine
  repeating itself is normal (NTP, backups, monitoring), and so is a fleet of identically
  imaged desktops. Fortiprint therefore calls a **cluster** only when:
  1. sessions from **different source IPs** reach similarity ≥ `cluster_threshold`
     (they are linked with union-find),
  2. the cluster spans ≥ `cluster_min_hosts` (3) source IPs,
  3. (default) each member carries at least one key signal of severity ≥2, and
  4. no member has a near-exact match in the baseline: its nearest-neighbour score is below
     `cluster_max_nn` (0.98). Source IPs that all do something the baseline already holds,
     from any source IP, are following a fleet routine, not running a campaign.

  The result is near-identical unusual behaviour from many source IPs: consistent with
  automation, sanctioned or not (a deployment, or a worm, botnet or repeated connections to
  authentication ports); the operator cannot be determined from firewall logs. Rule 4 matters
  at scale. Among thousands of workstations, a few always do the same mildly new thing on the
  same day, such as a first print job or a newly used app port. On the 2,500-host stress set,
  rules 1–3 alone flagged 245 benign sessions a day and rule 4 cut that to 6, with the planted
  botnet still clustered (measured with 0.3.0's fingerprints, before the session cap).
* **Auto-tuning (`fortiprint tune`).** Computes leave-one-out nearest-neighbour similarities
  over the baseline. The outlier threshold is the 0.5th percentile minus a 0.02 margin. This is
  the "auto-tuning thresholds" item from the blog's roadmap. The cluster threshold is *not*
  tuned. Every real fleet has near-identical sessions from different source IPs (NTP, updates,
  logons), so any high percentile of a session's best match from another source IP sits at
  about 1.0. The earlier rule (99.5th percentile + 0.01, capped at 0.995) always hit the cap,
  and then missed the planted botnet on both the demo and the stress set. These similarities
  between source IPs (`cross_host_nn`) are still reported for reference. The default outlier
  threshold is 0.90, which is close to what `tune` picks with 0.4.0 on the demo (0.9313) and on
  the 2,500-host stress set (0.9062 in the browser and 0.9074 in Python; see below).

  With a session cap, `tune` splits the baseline by its own cut into cap-boundary sessions and
  the rest. The outlier threshold comes from the rest only (from every session when the rest
  has fewer than 10), so the cap-boundary sessions no longer pull it down for every session.
  `cap_outlier_threshold` is suggested the same way from the cap-boundary sessions when there
  are at least 50 of them (else none, with `cap_outlier_note`), and `groups` gives each part's
  count and leave-one-out percentiles. Each session is still compared with the whole baseline.
  Python computes the full leave-one-out. The browser samples: its overall figures (sampled,
  `loo_nn`, `cross_host_nn` and the Vector DB histograms) come from an even sample of the
  baseline (every `max(1, floor(n / 3000))`-th row), as before, and each part is also sampled on
  its own (every `max(1, floor(n_part / 3000))`-th row) for its suggestion and `groups`, so a
  small cap-boundary part is neither thinned out nor over-represented. With the cap off there is
  one part and the result is as before. Sampling can move a suggestion slightly: on
  the 2,500-host stress baseline (18,856 sessions) Python suggests 0.9074 for the other sessions
  and the browser 0.9062, and both suggest 0.8565 for the cap-boundary ones. Sampling each part
  as well as the whole baseline makes the browser's tune do more searches than one even sample.
* **Learning (`detect --learn`).** Sessions that weren't flagged are added to the baseline and
  to the source IP profiles, in time order like the baseline itself, so the baseline follows drift. Flagged sessions are never learned
  automatically, which leaves room for analyst feedback. Sessions the baseline already holds are
  not added again. If any input was cut with other session settings than the baseline's (a JSON
  export), no session of that run is added, in the browser too. The browser's re-score of the
  last run never learns: its clean sessions were offered when the run was made, and a session
  flagged then may be clean only under the new thresholds.

## 5. Triage (heuristic, optional LLM)

`analyst.py` triages each anomaly in five separate parts, following the framework *Firewall
IP-Based Attack Classification Metrics*:

* **Attack assessment** (`attack_assessment`): a level (`no_indication`, `possible`,
  `suspected`, `likely` shown as "likely (firewall-only)", or `unknown` when the evidence is
  insufficient) with a 0–10 score, a label and the attack-type patterns behind it, each with
  its own qualifier, evidence and validation step.
* **Execution** (`execution`): `likely_scripted`, `consistent_with_interactive` or
  `mixed_unknown`, with the reasons and, only when its conditions hold, an
  adaptive-behaviour note.
* **Evidence quality** (`evidence_quality`): `good`, `limited` or `poor`, with the reasons
  and a fixed list of what this version does not check.
* **Impact** (`impact`): a fixed sentence, because firewall logs cannot establish impact.
* **AI involvement** (`ai_involvement`): a fixed sentence, because firewall logs cannot
  determine whether AI generated or controlled the activity.

The attack assessment uses attack-type signals only (the pattern table below). OUTLIER,
CLUSTER and similarity no longer add points: they are context and execution evidence.

| Pattern | From signal | Qualifier | Points | Validation step |
|---|---|---|---|---|
| horizontal scanning | `horizontal_sweep` | suspected | 5 | Validate ownership, authorisation and asset context; compare with monitoring, discovery and management tools. |
| vertical scanning | `vertical_scan` | suspected | 5 | Compare with authorised scanners, troubleshooting and the asset's role. |
| broad network discovery | `broad_discovery` | suspected | 4 | More suspicious from an asset without a discovery function: check the asset's role and approved scanners. |
| lateral movement | `lateral_admin_fanout` | possible | 6 | Correlate endpoint identity, processes and authentication events on the destinations. |
| restricted-service targeting | `blocked_admin_fanout` | possible | 2 | Check the raw action: a policy deny suggests a prohibited service; ip-conn only that nothing answered. Then check the policy, asset ownership and intended access paths; a blocked attempt does not establish intent. |
| new management-service access | `novel_service` with a newly permitted admin service | possible | 3 | Ports suggest services: confirm with application identification and host logs. |
| authentication abuse | `auth_service_repeat` | possible | 3 | Firewall traffic alone does not reveal failed logins: obtain identity, VPN or host authentication logs. |
| command-and-control | `periodic_beacon` to an external destination | possible | 3, or 4 when that destination is also a rare external peer | Validate against DNS, endpoint, proxy or threat-intelligence data. |
| exfiltration | `large_upload` | possible | 5 | Compare with backups and business transfers; firewall logs do not establish data contents. |

The qualifier is the strongest a pattern can carry, and a pattern is named with it
("suspected horizontal scanning", "possible lateral movement"). A pattern scores the most
points of its signals. Within a family (discovery, access, command-and-control, exfiltration)
the highest pattern counts in full and each further one adds 1, and the families add up to
at most 10. A sum of 1–3 is *possible*, 4–6 *suspected* and 7–10 *likely (firewall-only)*.
Command-and-control, exfiltration, lateral movement and authentication abuse are at most
*possible* from firewall metadata; scanning can be *suspected*. With several patterns the
overall level is at most one step above the strongest one. The score always lies in the
level's band (at most 3 for possible and 6 for suspected). Without any pattern the level is
`no_indication`, or `unknown` when the source IP has too little history (`new_host`) or the
evidence quality is poor; the score is then 0. ATT&CK labels come from the counted patterns
and are all marked *possible*.

Periodic connections to internal destinations are execution evidence, not
command-and-control: an internal relay used for C2 scores lower.

**Execution.** A session is `likely_scripted` ("Likely scripted automation") when it shows
any of: machine-speed fan-out; systematic scanning (a sweep, vertical scan or broad
discovery); a sequential target order (at least 80 % of consecutive new destinations
numerically adjacent, over at least 15 destinations with few ties in first-contact time);
regular timing (a beacon, to internal destinations too); fixed-interval retries of fully
blocked connections; near-identical sessions from other source IPs (CLUSTER); or a high
session-record rate (at least 100 destination/service pairs at 30 or more session records a
minute). Likely scripted automation does not identify who created or controlled the tool.
Otherwise a session with at least 10 flows, at least one connection with irregular timing (a
CV of 0.5 or more over `min_timing_intervals` (5) or more intervals) and none with regular
timing is `consistent_with_interactive`, with low certainty: tools can emulate these
patterns. Everything else is `mixed_unknown`. A likely-scripted session that first contacts a
new service at least 10 s after its first fully blocked connection gets an *adaptive behaviour
candidate* note with the framework's caveats: a blocked attempt may reach the tool only as a
timeout, firewall telemetry cannot distinguish human adjustment, conventional automation and
AI-assisted control, and correlation is not proof of response-driven adaptation. The class
stays `likely_scripted`.

**Evidence quality** is `poor` when the run has a major warning (the Splunk search may be
incomplete), `limited` when it has a minor one (for example skipped rows, sessions from an
older version, other session settings or accelerated summaries) or when the source IP has
fewer than `min_history` earlier sessions, fewer than 10 flows were analysed, at least as
many flows came after the window as inside it, or the count of flows after the window may be
incomplete (a time-sliced Splunk load counts them only to the end of the slice's search), and
`good` otherwise. Every rating carries the fixed text "Not checked by this version:
unrecognised firewall actions, duplicate records, whether denied traffic is logged,
connection outcome and device/VDOM scope.", so *good* means good within FortiPrint's checks.

Impact is always "Not established by firewall logs." and AI involvement always "Unknown; no
corroborating evidence."

The output is JSON with these fields: `summary`, `attack_assessment` {`level`, `label`,
`score`, `patterns` [{`key`, `name`, `qualifier`, `evidence`, `validate`}]}, `execution`
{`class`, `label`, `reasons`, `adaptive_note`}, `evidence_quality` {`rating`, `reasons`,
`not_checked`}, `impact`, `ai_involvement`, `context`, `attack_techniques` and
`recommended_actions`, plus `format` and `backend`. The recommended actions always start with
identifying the device and user behind the source IP at the session's start.

* `--analyst heuristic` (default) runs the triage offline.
* `--analyst claude` sends the evidence to Claude with structured output and server-side refusal
  fallback. The evidence is the fingerprint, features, nearest-neighbour scores, cluster
  membership, annotations and the session's edges in time order; the prompt asks for the same
  five parts and adds a context block that depends on why the session was flagged (OUTLIER or
  CLUSTER). The answer is held to the pattern table: no pattern stronger than its qualifier and
  a score within its level's band. Requires `pip install anthropic` and credentials
  (`ant auth login` or `ANTHROPIC_API_KEY`). If the SDK is missing, it falls back to the
  heuristic triage and records the error in the report.

## 5a. What FortiPrint does and does not assess

* It assesses attack-type patterns from firewall metadata: no indication, possible,
  suspected, likely (firewall-only), or unknown when the evidence is insufficient, with a
  0–10 score where 10 is the strongest firewall-only indication, never a confirmed
  compromise.
* It classifies execution as likely scripted, consistent with interactive activity, or
  mixed/unknown, with reasons. It never says who operated the activity.
* It rates the evidence quality as good, limited or poor from what it can check, and lists
  what it does not check: unrecognised firewall actions, duplicate records, whether denied
  traffic is logged, connection outcome and device/VDOM scope.
* It does not establish impact: "Not established by firewall logs."
* It cannot determine AI involvement: "Unknown; no corroborating evidence." In the
  framework's words: "Firewall logs can support detection of automation and malicious
  network activity. They generally cannot determine whether AI generated or controlled
  that activity."
* Allow is not success: an allowed flow shows the policy permitted it, not that a
  connection, logon or exploit succeeded. Deny is not intent: a blocked attempt may be a
  misconfiguration, and the initiating tool may see only a timeout. IP is not identity:
  see §6.

## 6. Deployment notes and limitations

* **Visibility.** The FortiGate only sees traffic that crosses it. Lateral movement inside one
  flat VLAN is invisible. Coverage improves with internal segmentation (server VLANs, east-west
  policies) or with `set log-all-traffic`/implicit-deny logging enabled on the relevant
  policies.
* **Logging.** Enable traffic logging (`set logtraffic all`) on the policies you care about. With
  only "security events" logging, most flows are missing. `logtraffic-start` doubles the volume
  for no benefit; fortiprint only needs session-close logs.
* **IP ≠ identity.** An IP address identifies a network endpoint at a time, not a person or
  device. DHCP churn, NAT, VPN pools, VDI, proxies and shared servers break the "source IP =
  entity" assumption, and FortiPrint's recommended actions always start with identifying the
  device and user at the session's start (DHCP, VPN, NAC, AD or FSSO logs). Mitigations: run
  on stable ranges, or join FSSO/DHCP logs and key on the `user` field. The parser already
  reads `user`, but the entity key lives in four places: `sessionize.py`, the SPL (`by src` in
  `spl.js`), `aggregate.js` and `rows.js`.
* **Always-on source IPs.** Before 0.4.0 a source IP that never went 30 minutes quiet had one
  endless session, and none at all in a time-sliced Splunk load. `session_cap` (default 24 h)
  gives it one session per UTC day; smaller caps give more looks at a higher cost (section 1
  has the rule and the measured cost of the 24 h cap; the Settings help's figures for 6 hours
  are estimates, not measurements). Those sessions are windows into activity already
  running, so they can get their own outlier threshold (cap-boundary sessions, section 4). A
  session that really begins within `idle_gap` after a multiple of the cap (before 00:30 UTC by
  default) is judged by that threshold too, and the threshold was never tested on an attack
  that starts there.
* **Beacon ceiling.** With the 15-minute window and 6 flows, `periodic_beacon` sees periods up
  to 180 s.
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
* **Not in this version.** A time-of-day token in the fingerprint was planned with the new
  signals and not done. Nor is anything that needs fields the search does not read today, or
  data other than traffic logs: connection outcome classes (timeout, reset, no reply), session
  duration and packet counts, device and VDOM scope, interfaces, NAT, and correlation with IPS,
  identity, asset or threat-intelligence data.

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
| OUTLIER/CLUSTER, tune, heuristic triage | Browser worker | The same rules as section 4 and the heuristic triage from section 5. The optional LLM triage becomes a *Copy LLM prompt* button: the app never calls a model itself. |
| Graph layout (ForceAtlas2), PCA, UMAP | Browser worker | Keeps the page responsive. |
| Rendering | Page: Preact, sigma.js 4 (WebGL2), ECharts 6 | |

The page talks to splunkd only through Splunk Web's own proxy
(`/<locale>/splunkd/__raw/servicesNS/<user>/<app>/search/v2/jobs`), as the signed-in user and
with the `X-Splunk-Form-Key` CSRF header. The SPL is generated from the engine config
(`src/splunk/spl.js`), so the idle gap, window, session cap and minimum flow count in Settings
change both the search and the engine together.

### Vector database

fortiprint embeddings are signed feature hashes, which are very sparse: about 40 of 2048
dimensions are non-zero. The app stores them as CSR rows (`Uint16` column ids, `Float32` values)
with columnar metadata and a lazily built inverted index. A query scores only the rows that
share a column with it, which gives **exact** cosine top-k with `==`/`!=` entity filters. That
is the same result the NumPy reference returns. Exactness matters here, because an approximate
index that misses the true nearest neighbour turns a normal session into a false OUTLIER.

The store was measured at 100k vectors derived from the demo baseline. One detect query (top-3
overall plus top-1 within the same source IP) took 5.3 ms at p50 and 7.0 ms at p95, using about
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

### Several browser tabs and Splunk users

Each browser tab runs its own engine with its own copy of the data in memory. IndexedDB holds
the shared copy, and these rules keep the tabs from undoing each other's work:

* **One database per Splunk user** (`fortiprint:<user>`). The databases of one Splunk site
  share an origin and are kept apart by name only, so a shared browser profile is not access
  control.
* **Baseline.** A save (build, append, clean sessions folded in after detection, *accept as
  normal*, import) checks, in the same IndexedDB transaction, that the stored baseline is the
  one this tab loaded. If another tab saved one since, the save is refused and nothing is
  written. Other tabs hear of every save over a `BroadcastChannel` and ask for a reload.
* **Detection run.** The newest run replaces the stored one, whichever tab made it.
* **Settings.** One stored record, read and changed in one step. A save writes only the
  values changed on the page, so a save from another tab is kept. Each engine call first takes
  over the stored record, with a message unless only what the *Data & baseline* tab remembers
  (time ranges, source IP lists, the learn box) or the thresholds' flag changed.
* **Thresholds and tune results** belong to one baseline. After another tab changed the
  baseline, tuning (Auto-tune, Run tuning), *Keep current thresholds*, the Apply buttons and an
  OUTLIER or cap-boundary OUTLIER threshold set by hand are refused until the page is reloaded.
  Other settings can still be saved.
* **Labels and notes.** A save changes only its own session's entry, read and written in one
  step. A label chosen without an edited note keeps the note that is stored.

What is typed but not saved lives only in the page. It is kept while the page's other tabs
are shown and lost on reload.

### Hosting in Splunk Web

The main view is `<view template="pages/splunk_ui_app.html" type="html">`. Splunk's own
template loads `/config` and then `appserver/static/pages/<view>.js` into an empty page, with no
dashboard framework in the way. The engine ships as `.mjs` files for two reasons:

* Splunk Web prepends an i18n preamble to static `.js` files, which breaks ES modules.
* `.mjs` files are served untouched, so the engine can run as a module Web Worker.

If a worker cannot start, the page imports the engine onto its own thread. A Simple XML 1.1
view mounts the same bundle for versions without the template.

The page uses no CDN, `eval`, `blob:` workers, iframes or Splunk-internal JavaScript modules.
That keeps it compatible with a strict `script-src 'self'` CSP and is meant to pass
AppInspect's hotlinking and static-file checks. Splunk AppInspect itself has not been run on
the package; `npm run check` is a heuristic check in its style and does not replace it.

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
sweep has no window cap. It matched the Python reference exactly on the same data. On the demo
data with 0.4.0, every session the search returned matched `fortiprint export` (90 live and
825 baseline sessions, bursts included). The times differ only by Splunk's rounding to
microseconds (at most 7.15e-7 s), and the interval statistics computed from them in the last
digits.

Every other `streamstats` in the search is cumulative per group (`last()`, `sum()`, `min()`), so
none is affected by the `max_stream_window` limit.

### Memory of the search, and the session-cap lines

The search's memory peaks where `appendpipe` copies the flow rows for the burst sweep. Fewer
fields per row keep that peak lower, and a `fields -` before `appendpipe` frees nothing. So
`_raw` and the other internal fields are dropped first, nine fields per flow are kept, and the
session lines reuse field names (`prev_t`, `s_start`, `e_prev`) instead of adding temporary
ones. A comment in `buildEdgesSpl` explains why the reused names give the same sessions.

The first 0.4.0 form of the session-cap lines added five temporary fields per flow and raised
that peak. The present form returned the same rows in Splunk in every case compared: the demo
baseline and live day, the stress live day and a day that crosses midnight, a 4 h cap, window
0 and 7,200 s, idle gap 600 s, one source IP, one /24, and sliced loads of 3, 10 and 14 jobs,
as admin and as a user-role account. Its peak is close to the cap-off search's. Peak memory of
the search process (VmHWM, MiB; lowest–highest of 2 or 3 runs):

| Job | First form | Present form | Cap off |
|---|---|---|---|
| Stress live day, one job (5,443,667 events) | 1,840.1–1,847.1 | 1,464.2–1,465.6 | 1,427.0–1,428.6 |
| Stress day across midnight, one job (5,460,561 events) | 1,694.8–1,696.7 | 1,311.1–1,315.3 | 1,271.4–1,272.5 |
| Demo baseline, one job (471,211 events) | 1,581.2–1,594.4 | 974.0–983.2 | 949.3–955.8 |

Jobs filtered to one source IP or one /24 peaked at 102.1–103.2 MiB in both forms. Run time was
about the same, within the noise of other load (`splunk_app/stress/results/spl_memory_040d.json`).
The data model and `tstats` sources were not run in Splunk with the present lines, because the
test CIM app had been removed. The session lines are the same text for every source, and a
check of both forms against a model of the SPL commands found no difference (1,620 flow sets,
772,420 rows).

### Known gaps

* **Wide sweeps.** One scanning session produces one row per peer and service, so very wide
  sweeps inflate the SPL result set. The engine is unaffected, and the graph view caps sessions
  and peers.
* **One baseline per Splunk user and browser profile.** There is no central copy; analysts
  exchange bundles.

