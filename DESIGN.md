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
  2. the cluster spans ≥ `cluster_min_hosts` (3) hosts, and
  3. (default) each member carries at least one key signal of severity ≥2.

  The result is an "army of clones doing something unusual", which is the worm, botnet or
  credential-spraying pattern.
* **Auto-tuning (`fortiprint tune`).** Computes leave-one-out nearest-neighbour similarities
  over the baseline. The outlier threshold is the 0.5th percentile minus a 0.02 margin. The
  cluster threshold is the 99.5th percentile of cross-host matches plus 0.01, capped at 0.995.
  This is the "auto-tuning thresholds" item from the blog's roadmap.
* **Learning (`detect --learn`).** Sessions that weren't flagged are added to the baseline and
  to host profiles, so the baseline follows drift. Flagged sessions are never learned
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
  `MilvusStore` is untested against a live server.
* **Data handling.** The default embedder and analyst never send data off-box. Choosing
  `openai` or `claude` sends fingerprints, which contain internal IPs, to that provider.
