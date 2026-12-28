# FortiPrint

FortiPrint flags unusual FortiGate traffic per source IP and triages it. It cuts traffic
into per-source-IP activity sessions (a new one after 30 minutes of silence, and one a day
for source IPs that never go quiet) and fingerprints the first 15 minutes of each, from IP
interactions only. Activity that runs across midnight UTC and began 15 minutes or more before
it also gets a new session just after midnight. It then embeds the fingerprints and compares
them with a baseline in a vector database. It reports two kinds of finding:

* **OUTLIER:** a session unlike anything in the baseline. Unusual is not the same as
  malicious.
* **CLUSTER:** near-identical sessions from three or more source IPs (by default):
  consistent with automation, sanctioned or not; the operator cannot be determined from
  firewall logs.

Each finding gets a triage in five separate parts: attack assessment, execution, evidence
quality, impact and AI involvement (see *What FortiPrint can and cannot tell you*).

Three views help you investigate a run (see *Patterns*, *Campaigns* and *Threat IPs*):
**Patterns** lists the attack-type patterns found in every analysed session, flagged or not;
**Campaigns** groups flagged sessions that belong together, in one run and across days; and
**Threat IPs** has one row per source IP, with what it did, whether the baseline knew it, and
whether it touched an address on a threat-intelligence list (a built-in CISA list and your own
indicators, see *Threat intelligence*). None of them flags a session: only OUTLIER and CLUSTER
do.

Everything after the search runs in your browser: the engine, the vector database (IndexedDB),
the detection and the graphs. The app has no server-side code, scripted inputs, KV Store
collections or external network calls. It never contacts a listed address and fetches no
list.

## Install

Install the app on your search heads only. It has no parts for indexers or forwarders.

1. In Splunk Web, open **Apps → Manage Apps → Install app from file**, upload
   `fortiprint-<version>.spl`, and restart Splunk if it asks you to.
2. On a search head cluster, deploy the app from the deployer like any other app.

## Setup

1. Edit the `fortiprint_traffic` macro (Settings → Advanced search → Search macros) so that it
   selects your FortiGate traffic events, for example:
   `index=firewall sourcetype IN ("fortigate_traffic", "fgt_traffic")`. To read the CIM
   Network_Traffic data model instead, see *Reading the CIM data model* below.
2. Open **FortiPrint** and set your internal networks on the **Settings** tab. By default
   they are the RFC 1918 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) plus
   100.64.0.0/10 (carrier-grade NAT) and fc00::/7 (IPv6 unique local). Only source IPs in
   these ranges are fingerprinted.
3. On **Data & baseline**, search 1–4 weeks of history, build the baseline, then search recent
   traffic and press **Analyse**.
4. Optionally, add your own threat indicators, and turn the built-in CISA list off or on, under
   **Settings → Threat intelligence** (see *Threat intelligence*).

## Thresholds and auto-tune

A session is an OUTLIER when its nearest baseline session is less similar than the OUTLIER
threshold (0.90 by default). **Auto-tune** on *Data & baseline* (or *Run tuning* on the
*Vector DB* tab) suggests a threshold from the baseline itself: each baseline session is
compared with the rest, and the suggestion is a low percentile of those similarities minus a
margin. **Apply** sets it; re-score the last run to see the effect. *Re-score last run* only
judges the last run again: it never adds sessions to the baseline, even with *fold clean
sessions into the baseline* ticked. Only **Analyse** does that.

After *Build baseline* replaces the baseline, or an import brings one whose thresholds were
not tuned for it, the *Thresholds* card says that the thresholds are not tuned for it. A
bundle records whether they were; for a Python state or an older bundle, OUTLIER thresholds
that differ from the defaults count as tuned (a CLUSTER threshold does not). The note is not
shown for a baseline of fewer than
10 sessions, which auto-tune cannot use (the *Auto-tune* button says why). The note goes
away when you apply an auto-tune result, change an OUTLIER threshold in *Settings*, or press
**Keep current thresholds** to use the thresholds shown for this baseline.

With the session cap on, sessions that start less than the idle gap after a multiple of the
cap (00:00–00:30 UTC with the 24-hour cap and the default idle gap) are *cap-boundary
sessions*. Most are an always-on source IP's activity cut at the boundary, usually a server's,
rather than its real start, and they resemble each other less than other sessions do. A
session that really begins in that interval is one too. Auto-tune therefore suggests the
OUTLIER threshold from the other baseline sessions only, and a separate *Cap-boundary OUTLIER
threshold* from the baseline's cap-boundary sessions when it has at least 50 of them. **Apply**
sets both; with too few, the cap-boundary threshold is cleared and those sessions use the
OUTLIER threshold. You can also set it under *Settings → Detection* (empty: the OUTLIER
threshold). It stays editable while the session cap is off: a re-score of a run made with the
cap, or files exported with it, still have cap-boundary sessions. When you load files cut in
different ways together, each session counts by its own file's settings: one from a file cut
without the cap is never a cap-boundary session. No session is left out: every one is scored
and can be flagged. The *Anomalies* tab names the cap-boundary threshold when a run used one,
as does the *Overview*'s OUTLIER tile, and the session panel says which threshold a
cap-boundary session was compared with.

**Run Auto-tune and Apply after building a baseline with the session cap on.** The default
thresholds give cap-boundary sessions no threshold of their own. On a test day of 2,500 hosts,
10 of the 395 sessions that started in the first two minutes after midnight UTC, all benign,
were flagged with the default thresholds (about 2.5%), and 2 of 395 with Auto-tune applied. On a test day of 20,000 hosts, 2 of 3,091 were flagged with
Auto-tune applied, against 43 of 3,091 with one tuned threshold for every session. Each result
comes from one test day. The costs:

* The OUTLIER threshold, tuned without the cap-boundary sessions, is higher (0.9062 instead of
  0.8796 on the 2,500-host test baseline), so more ordinary sessions are flagged: 10 of the
  3,363 benign sessions that started after the first two minutes, instead of 6.
* The cap-boundary threshold is lower (0.8565 on that baseline; 0.9033 against an OUTLIER
  threshold of 0.9378 at 20,000 hosts). On both test sets only servers and IoT devices had
  cap-boundary sessions, and no attack started in that interval, so the lower threshold was
  never tested on an attack that starts just after midnight UTC.
* Auto-tune samples each group of sessions, so it makes up to three times as many
  comparisons: on the 2,500-host baseline it took 3.1 seconds in the engine benchmark, against
  1.4 seconds with one threshold.

## What FortiPrint can and cannot tell you

FortiPrint sees firewall metadata only: source and destination IPs, ports and protocols,
the firewall's action, byte counts and timing. Its triage keeps five parts separate:

* **Attack assessment:** no indication, possible, suspected, likely (firewall-only), or
  unknown when the evidence is insufficient, with a score from 0 to 10. The score uses
  attack-type signals only (scanning, discovery, admin-port fan-out, blocked admin-port
  attempts, new management-service access, authentication-port repetition, beaconing, large
  uploads); being an OUTLIER or part of a CLUSTER adds nothing. 10 is the strongest indication
  firewall logs can give, never a confirmed compromise. Command-and-control, exfiltration,
  lateral movement and authentication abuse are at most *possible* from firewall logs; each
  needs endpoint, identity or other evidence to confirm. A threat-intelligence listing can add
  to this (see *What a listing does to the triage*): a contact with a listed address is a
  pattern of its own, at most *possible*, and a listed beacon or upload destination can make
  command-and-control or exfiltration *suspected*.
* **Execution:** likely scripted, consistent with interactive activity, or mixed/unknown,
  with reasons. Likely scripted automation does not identify who created or controlled the
  tool.
* **Evidence quality:** good, limited or poor, from the history, the sample size and the
  data source. FortiPrint does not check unrecognised firewall actions, duplicate records,
  whether denied traffic is logged, connection outcome or device/VDOM scope, so *good*
  means good within those checks. Sessions that last much longer than the analysed window
  (the first 15 minutes by default) are usually rated limited, because only the window is
  scored: when at least as many flows come after the window as inside it, the evidence is
  limited. Applied to every session, this rule rates 83 of the demo's 90 live sessions
  limited in one search; when the day is loaded in one-hour time slices, 85 of 90 are rated
  limited, most because of the slice-end mark (see *Searching only some source IPs*;
  computed, not measured in Splunk).
* **Impact:** not established by firewall logs.
* **AI involvement:** unknown. Firewall logs can support detection of automation, but they
  generally cannot determine whether AI generated or controlled the activity.

Four rules apply everywhere:

* **Allowed is not success.** An allowed flow shows that the policy permitted it, not that
  a connection, logon or exploit succeeded.
* **Blocked is not intent.** Blocked means the firewall action was deny, drop, reject or
  blocked; on raw and data-model events also ip-conn (no reply); on accelerated summaries
  the data model's blocked (policy denies and UTM blocks). A blocked count is not a count
  of policy denies, and a blocked attempt can be a misconfiguration.
* **An IP address is not a person or device.** DHCP, NAT, VPN pools, VDI and proxies change
  who is behind an address. Identify the device and user at the session's start (DHCP,
  VPN, NAC, AD or FSSO logs) before acting.
* **A listing is reputation, not behaviour.** An address on a threat-intelligence list is one
  that someone saw used for an attack at some time; cloud and VPS addresses have often been
  reassigned since. A contact with it shows that a host reached it, not what was exchanged,
  and not who operated the activity or whether AI was involved.

Only OUTLIER and CLUSTER flag a session. A pattern match in a session that was not flagged, and
a contact with a listed address, are shown on the *Patterns* and *Threat IPs* tabs, never as
anomalies, so the false-positive rates are those of 0.4.x.

Not in this version: the fingerprint has no time-of-day feature. FortiPrint does not use
connection outcomes (timeouts, resets), durations, packet counts, interfaces or NAT, does not
tell apart the same source IP on different devices or VDOMs, and does not read IPS logs,
identity sources or an asset inventory. When a run comes from files cut in different ways and
any of those cuts differs from the baseline's session settings, *Accept as normal* is refused
for every session of the run, and none of its clean sessions is folded into the baseline.

*Settings → Approved sources and asset roles* only annotate findings: an approved source is
still scored, because an approved source can still be compromised. Record your conclusion
on each anomaly (true positive, false positive, expected, unknown); the Overview's
*Analyst validation* card counts them.

### Logging

* **Visibility.** The FortiGate only sees traffic that crosses it. Lateral movement inside
  one flat VLAN is invisible. Coverage improves with internal segmentation (server VLANs,
  east-west policies) or with `set log-all-traffic`/implicit-deny logging enabled on the
  relevant policies.
* **Logging.** Enable traffic logging (`set logtraffic all`) on the policies you care
  about. With only "security events" logging, most flows are missing. `logtraffic-start`
  doubles the volume for no benefit; FortiPrint only needs session-close logs.

## Patterns

The **Patterns** tab lists the attack-type patterns of the attack assessment: horizontal
scanning, vertical scanning, broad network discovery, lateral movement, restricted-service
targeting, new management-service access, authentication abuse, command-and-control and
exfiltration, and *contact with a listed address* when a threat-intelligence source is on.
Every pattern is shown, also when no session has it, so you see what was looked for. Each has a
stable key, such as `horizontal_scanning`, that never changes; the filters, the CSV columns and
the command-line report use it.

After detection, FortiPrint looks for these patterns in **every** analysed session, not only in
the flagged ones:

* **Flagged:** anomalies that carry the pattern, counted by their level ("1 likely, 2
  suspected").
* **Not flagged:** sessions that match the pattern but were not flagged. This is a *pattern
  match, not flagged*: it gets no level, no score and no assessment, and it never makes the
  session an anomaly. Only OUTLIER and CLUSTER flag a session, so pattern matching changes no
  false-positive rate. Such a session is still learned as clean when you press **Analyse**
  with learning on, as before: a match is not a verdict, and leaving these sessions out of the
  baseline would change later detection.
* **Ceiling:** the strongest level the pattern can give ("at most suspected" or "at most
  possible"); the ATT&CK technique is marked *possible*.
* **Hide approved sources** (on by default) leaves sessions from approved sources (*Settings →
  Approved sources*, on the session's own day) out of the not-flagged counts and says how many
  it left out.

A row opens the pattern: its validation step, what firewall logs cannot show for it, and its
sessions, flagged ones first, 50 at a time. Each session opens in its panel; **Show in
Anomalies**, **Show in Threat IPs** and **Show in network graph** take the pattern's sessions or
source IPs to those tabs. The chart under the table counts each pattern's source IPs by the
level of their flagged sessions, with a hatched part for source IPs that were never flagged
with it. The **Catalogue** view lists everything FortiPrint looks for, what it covers only in
part, and what traffic logs cannot show (logons, payloads, DNS names, the user or device behind
an address, host-level stages, traffic that does not cross the firewall); a session with a
pattern counts once in each of its patterns' rows.

**The routine pattern.** *New management-service access* is a known source IP's first permitted
connection to an admin or database port. It is routine for a new application, so it carries a
*routine* tag and does not lead the "not flagged" counts on *Threat IPs* (it is shown on
request). It is matched against the baseline, so it repeats every day until those sessions are
learned (**Analyse** with learning on, or *Accept as normal* on the session). On a generated
test day of 2,500 hosts, every one of the 113 not-flagged pattern matches was this pattern; at
20,000 hosts all 1,315 were. 8 of the 19 flagged sessions at 2,500 hosts, and 91 of the 100 at
20,000, carry no pattern at all: they were flagged for being unusual or clustered.

The session panel of an unflagged session with a pattern shows a *Patterns (not flagged)* block
with the evidence and says that no assessment was made. The run's CSV export gains a
`patterns_not_flagged` column; `patterns` still holds the patterns of flagged sessions only.

## Campaigns

The **Campaigns** tab groups flagged sessions (OUTLIER or CLUSTER) that belong together. Four
links join two flagged sessions, each shown in words:

* **same CLUSTER** ("same CLUSTER C1"): both are in the same CLUSTER of one run;
* **shared address** ("shared 203.0.113.9"): both reached the same rare external address (an
  external peer no baseline source IP used, a beacon or upload destination that few source IPs
  of the fleet use, or a listed address that counts). An address that more than 5 source IPs
  of the run reached (or 2 % of them, when that is more) links nothing unless at least half of
  those source IPs were flagged, so hosts that sync to the same cloud service do not form a
  campaign;
* **same source IP and pattern**: the same source IP with at least one attack-type pattern in
  common;
* **similar sessions** ("similar sessions (0.97)"): two sessions that share a pattern and whose
  fingerprints are near-identical (cosine similarity at least *Settings → Campaigns → Link
  similar sessions*, 0.95 by default; 0 turns this link off). Only sessions scored against the
  same baseline are compared.

What never links: a pattern alone, the same /24 (shown, never a link), time alone, the same
threat-intelligence list, a common address, and approved sources, which are left out (the tab
says how many). A group is a campaign when it has two or more source IPs or a CLUSTER member;
across days also when its sessions come from two or more analyses.

* **This run** lists the campaigns of the last run (R1, R2, …). A group that only a CLUSTER
  holds together, with no pattern and no shared address, has the badge *cluster only*; the
  *Overview*'s CLUSTER table shows those too. When a run has more than 2,000 flagged sessions
  with a pattern, the similar-sessions link is not looked for in that run (it compares every
  pair), and the tab says so; the other links still apply.
* **Across days** (with *Settings → Campaigns → Keep a campaign history in this browser*, on by
  default) keeps the flagged sessions of each analysis in this browser and links them across
  days (K0001, K0002, …; an id is never reused, and a campaign that merges into another keeps
  pointing to it). The history holds the last 30 days of data by default (*Days of history*,
  1–365), counted back from the newest data analysed, not from today's date, and at most 10,000
  flagged sessions (the oldest go first). It holds flagged sessions only: no aggregates and no
  edges. A CLUSTER links only sessions of the same analysis; the same-source and
  similar-sessions links join only sessions read from the same place (the same Splunk base
  search or data model, or files); a shared address links across them. Use one browser profile
  for one site, as for its baseline. After a baseline rebuild, earlier sessions keep their levels
  and still link through shared addresses and the same source IP and pattern, but not as
  similar sessions, which compare sessions scored against the same baseline only; the timeline
  marks the day of the rebuild. Cluster-only groups are listed only with **Show cluster-only
  groups**.

The timeline has one lane per campaign (the first 30 of the list) and one cell per UTC day (per
hour for a run of at most two days). A cell is *flagged* (filled, with the count), *analysed,
not flagged* (outlined, "0"), *–* (no analysis covered those source IPs that day) or *not recorded* ("?",
dashed: the history keeps a source IP's analysed days only from its first flagged session on), so
the states differ by more than colour; *Table view* gives the same cells as text. A campaign
opens its detail: its member sessions (those of the current run open in the session panel),
a timeline of its source IPs, the shared addresses with the source IPs that reached them, why
each pair is linked, the most of its source IPs active in one hour, and badges:

* *looks scheduled*: one source IP on 3 or more days, every session starting within 30 minutes
  of the same time of day (UTC), as a backup job or a scanner on a timer would;
* *one source, routine pattern*: one source IP linked only through new management-service
  access;
* *new in this run*.

**Mark campaign as expected…** and **Mark campaign as false positive…** ask first, then label
every member session, earlier ones included. Campaigns whose sessions are all labelled expected
or false positive are dimmed and sorted last; **Hide campaigns reviewed as expected or false
positive** hides them. **Approve a source…** opens *Settings → Approved sources* with a new line
for the source IP; fill in the purpose and owner and save. Saving a change to the approved
sources, the days or the similarity links the kept history again at once.

Campaigns are display only: they flag nothing and change no level, score, assessment or
prompt. **Clear campaign history…** on this tab or in *Settings* deletes the history after
asking; *Clear everything* deletes it too, a new baseline does not. When the history does not
hold the last analysis, the tab says why (see *Troubleshooting*).

## Threat IPs

The **Threat IPs** tab has one row per source IP that FortiPrint analysed in the last run, plus
one for each host that contacted a listed address only outside an analysed session (*no analysed
session*: found by the contacts search over the whole load, see *Threat intelligence*). The
header says what a row covers: only the first 15 minutes of each session are analysed (flows
after it are counted, not analysed), sessions under the minimum flow count are neither, and "seen
before" means the baseline at detection. An IP address is a network endpoint at a time (NAT, VPN
pools, DHCP), not a device or person.

**Tiles** (each for the source IPs of the table, in the scope chosen):

| Tile | Value | Click |
|---|---|---|
| Source IPs | source IPs analysed; external ones and those with listed contacts only in the note | Show All |
| Likely or suspected | source IPs whose worst level is likely or suspected | Show Likely or suspected |
| New vs baseline | new source IPs and new ones in a known /24 (/64 for IPv6); the note counts returning ones and those with a thin history | Show New |
| Analysed flows | flows in analysed windows; flows after the window in the note | – |
| Blocked share | blocked flows ÷ analysed flows; with none, "denied traffic may not be logged" | – |
| Likely or suspected with blocked flows | those with at least one blocked flow; the note counts those that then got a new permitted service in the same session (a deny is a standing rule, not a reaction) | – |
| Threat intel | source IPs with a permitted contact to a listed address that counts; attempted only, listed source IPs and common addresses in the note | Show Intel |
| Patterns, not flagged | source IPs never flagged that match a pattern other than the routine one, approved sources left out | Show Patterns, not flagged |
| Rare external peers | flagged source IPs with a rare external peer; unflagged ones with one in the note | scrolls to *Listed and rare addresses* |

When the analysed data covers two or more whole UTC days and the run loaded every source IP, the
*Source IPs*, *Likely or suspected* and *Analysed flows* tiles and the charts compare the second
half of those days with the first ("+12 (+4%) second half vs first half"); otherwise there is no
change line. *Source IPs over time* and *Flows over time* chart the run by hour (or by day for
longer runs), each with a *Table view*.

**Source table.** **Show** picks the rows: *Flagged or intel* (the default), *Likely or
suspected*, *Flagged*, *Intel*, *Listed, not usable* (only shared, common, ignored or range
matches), *Patterns, not flagged*, *New*, *All*, and *External* when the run has external source
IPs. The search box takes an address or its start, a CIDR range (`10.20.1.0/24`), a pattern key
or name, an ATT&CK id, a signal, a cluster id or a campaign id; the *Patterns*, *Campaigns* and
second-table buttons add removable chips ("pattern …", "campaign …", "contacted …"). The columns
are Level, Score, Source IP (with tags such as *external*, *approved source* and its asset role),
Patterns (of flagged sessions, then muted "not flagged: …"), Intel, Flagged (anomalies /
sessions), Flows, Blocked share and Baseline. A source IP that was not flagged reads *not
flagged*, without a score. Rows are sorted by level, score, threat intel, not-flagged patterns,
anomalies and flows, then by address; a header sorts all rows. There is no row limit: rows come
500 at a time (**Show 500 more**). **Export CSV** writes every row of the current view with every
metric.

**Panel.** A row opens the source IP's panel: when it was seen; its baseline class; its traffic
(sessions, analysed flows, flows after the window, bytes sent and received, sent to external
addresses); its allowed and blocked mix; its worst level, anomalies and CLUSTER ids; execution;
"AI involvement: unknown; no corroborating evidence."; one line per threat-intel hit with its
own **Events in Search**; its patterns; its campaign; its top destinations and services; its
labels; its sessions (each opens in the session panel, flagged or not); and an activity chart.
**Show in network graph**, **Its destinations** (*Destinations* filtered to `src:` and the
address), **Events in Search** and **Events in Search, last 7 days** (inside Splunk Web) work as
in the session panel.

**Baseline classes** are recorded at detection: *returning* (at least the minimum history of
baseline sessions), *thin history*, *new in a known /24* (another baseline source IP in the same
/24, or /64), *new*, and, for external source IPs scored against a baseline built with *Sources:
internal*, *outside the baseline's scope* (not counted as new).

**External source IPs.** With *Settings → Sources: internal* (the default) the tab says that
external source IPs are not loaded and how to include them: set *Sources: all*, then build the
baseline and load the live data again (both need it: more data, and every external source is new
until the baseline holds it). When a run has external source IPs, a **Source IPs** control
picks *Internal*, *External* or *All* (All by default); the tiles, charts and tables follow it,
and the External view shows what fits inbound traffic: permitted / blocked flows, permitted flows to a new service
after a block, internal targets, services, and first and last seen. Listed external addresses
that reached your hosts are in *Listed and rare addresses* either way.

**Listed and rare addresses**, under the source table, lists every listed address the run saw
(in either direction, counting or not), every rare external peer of an anomaly, and every beacon
and upload destination of an anomaly, at most 2,000 rows, with the reasons as badges, the
direction, the source IPs (flagged), flows, blocked flows, bytes sent, top services, first and
last time, and whether the figures cover analysed sessions or the whole load. A row opens its
hits, each with **Events in Search**, **Source IP in this tab** and **Pairs in Destinations**;
**Show its source IPs** filters the source table to the source IPs that reached it. A
rare external peer is not malicious: CDNs rotate addresses. Permitted is not success. A listing
is reputation, not behaviour.

**"–" is not zero.** A cell reads "–" only when something was not looked up or is not available,
and its title says why, for example "run made before 0.5.0: re-score it on Data & baseline".
*Not listed* means every threat-intel source that is on covered the address over the whole load;
*not listed (analysed sessions)* means one covered it only in analysed sessions.

## Threat intelligence

FortiPrint matches the addresses in your traffic against threat-intelligence lists. It never
contacts a listed address and never fetches a list: the lists are the one built into the app and
the one you type.

* **CISA ARTEX IP indicators (built-in)**, *Settings → Threat intelligence*, on by default: the
  209 IP indicators (207 IPv4, 2 IPv6) of CISA's Sigma rule 261455 r1 v1, "Detects ARTEX
  Framework IOCs and TTPs" (TLP:CLEAR), retrieved 2026-12-18, with ids `c261455:87` to
  `c261455:295`. All are **low confidence**: a match on this list never raises a session above
  *suspected* (a session that is *likely* from its own patterns stays likely). 4 are shared
  egress addresses (many unrelated users share them) and never score. CISA warns that listed
  cloud and VPS infrastructure may be historical: do not block on a single match. *Show
  indicators* lists them. The list has no per-entry dates.
* **Your indicators**: one entry per line, an address or a CIDR range, an optional label and an
  optional weight from 0 to 100 (no weight counts as 1), for example `203.0.113.7, partner
  feed, 80`. Public addresses only; ranges no wider than /16 (IPv4) or /32 (IPv6); a /32 or
  /128 is an address; at most 500 entries; lines starting with `#` are ignored. A label with a
  comma and no weight ends with a comma (`203.0.113.7, feed a, b,`). *Minimum weight* (default
  1) leaves out entries with a lower weight. They count as a normal-confidence source.
* **Ignore**: one entry per line, an address, a CIDR range or a built-in id (`c261455:142`), a
  reason, and an optional expiry (`YYYY-MM-DD`, through that UTC day of the session). At most
  500 entries. A reason with no expiry whose last comma part reads as a date (or is empty) ends
  with a comma (`203.0.113.7, ticket 7, 2026-01-01,`). Ignored matches are shown greyed and
  never score.
* A Splunk lookup source (CSV, KV store or Enterprise Security `ip_intel`) is planned for
  0.5.2; 0.5.0 and 0.5.1 have none.

Matching runs at each **Analyse** and re-score, with the settings saved then; a run keeps the
lists it was matched with.

**What is searched.** Analysed sessions are always matched. Beyond them:

* **Log files** loaded in the browser: every parsed flow (the *Data & baseline* tab says "Listed
  addresses matched over all … parsed flows"). Session files hold no flows, so their sessions are
  matched in analysed sessions only.
* **A live Splunk load** runs one more search after its edge searches, the **contacts search**,
  which finds every flow of the loaded range to or from a listed address, also flows of
  sessions too short to analyse (*Settings → Threat intelligence → Search all traffic of a
  Splunk load for listed addresses*, on by default). Analysed sessions see about a quarter of the
  contacts on generated test data. On raw events and accelerated summaries it is narrowed to the
  listed addresses; the CIM data model's events cannot be narrowed, so that search reads the
  whole range. With accelerated summaries, IPv6 entries are not searched and are matched in
  analysed sessions only. The *Data & baseline* tab gives its result ("Contacts search: 10 rows
  for 213 listed addresses and ranges over the whole range (3.1 s)"), the entries it could not
  search, and whether it failed; a failed or partial search leaves the rest matched in analysed
  sessions only. Your indicators are written into that search, so they appear in your Splunk
  search history and the `_audit` index. Rows per kind are capped (20,000 outbound to listed
  addresses, 5,000 inbound from them, 5,000 and 2,000 for range-only matches); a class over its
  cap is marked partial.

**Roles and outcomes.** In an assessment, a match is *contacted* (a host of yours reached a
listed address and the firewall permitted at least one flow), *attempted* (only blocked flows) or
*listed source* (an analysed source IP is itself listed). On *Threat IPs*, each hit is a *listed
destination* or a *listed source (inbound)* (a listed address reached one of your hosts), and
*permitted* or *blocked*. "Permitted, nothing received" says that no byte came back: a permitted
connection is not an exchange.

**Which matches count.** A match counts (it is *usable*) when it matched an exact address, not a
range; the address is not a shared egress address; it is not ignored on that day; and it is not
**common**. An address is common when 3 or more baseline source IPs used it, or more than 20 (or
2 %) of the run's source IPs: a CDN, SaaS or reassigned cloud address would otherwise count for
every host that uses it. Every other match is shown, greyed with its reason ("listed (shared)",
"listed (common: 42 hosts)", "listed (ignored)", "listed (range)"), and never scores. A range in
your list is matched (and shown, never scored) only when it covers at most 256 of the run's
addresses, or 1 % when that is more; all ranges are dropped when together they would add 500
or more addresses and more than 5 %. Exact addresses are always used.

**What a listing does to the triage.** A listing never flags a session and never changes OUTLIER,
CLUSTER, the evidence quality or what is learned. On a flagged session:

* A match that counts, other than one that lifts a pattern (next point), adds the pattern
  *contact with a listed address*: 2 points for a permitted contact (or a listed source with
  permitted flows), 1 for blocked attempts only. Alone it makes the session at most *possible*
  with a score of at most 2. Beside a behavioural pattern it adds to the score within the
  level's band, never changes the level and never counts as a second pattern.
* A listed beacon destination lifts *command-and-control*, and a listed upload destination lifts
  *exfiltration*, to *suspected* for that session (+1 point). With your indicators this can make
  a session *likely (firewall-only)*; a lift from the low-confidence built-in list never does.
  For example, a lone command-and-control pattern to a rare external peer goes from possible / 3
  to suspected / 5; the demo's CLUSTER hosts go from suspected / 6 to likely (firewall-only) / 8
  with their beacon destination on your list, and stay suspected / 6 with it on the built-in
  list.
* The assessment's context names each listing ("is listed by CISA ARTEX (c261455:142, low
  confidence) … A listing is reputation, not behaviour; listed cloud and VPS addresses are often
  reassigned."), and a recommended action says to check what the host exchanged with the address
  (proxy, DNS, EDR) before blocking. AI involvement stays "Unknown; no corroborating evidence.":
  the ARTEX list names infrastructure linked to an AI-driven penetration-testing framework, and a
  contact does not show who operated the activity or whether AI was involved.
* The copied LLM prompt carries the matches (labels and keys cleaned and cut, never a
  description) only when there is one; without a match it is the 0.4.1 prompt.

Clean sessions with a listed contact are learned as before; the run counts them ("Learned
sessions with a listed contact") so you can review them.

**Where it shows.** The *Overview*'s *Threat intel* tile, the *Threat IPs* tab (tile, Intel
column, panel lines, *Listed and rare addresses*), a *listed* chip on the source IP in
*Anomalies* (the filter word `listed` finds them), a *Threat intel* section in the session panel
for flagged and unflagged sessions alike, an *Intel* column and the filter word `listed` on
*Destinations*, a ring around listed addresses in the *Network graph*, and an `intel` column in
the run's CSV export.

**What firewall logs cannot show.** A proxy or NAT in front of the FortiGate hides the listed
address; traffic the FortiGate does not log is not matched; domains, file hashes, user agents and
command lines on the CISA list are not in traffic logs and are not used.

## Searching only some source IPs

Both **Search Splunk** panels on **Data & baseline** take an optional list of source IPs and
CIDR ranges, IPv4 or IPv6, up to 100 entries separated by commas, spaces or new lines: for
example `10.1.2.3, 10.1.5.0/24`. The search then keeps only sessions from those source IPs. The list
replaces *Settings → Sources* for that search; left empty, that setting applies (internal
source IPs only by default). Each panel remembers its list.

* **Detect:** FortiPrint computes every value per source IP and compares each session with
  the baseline only, so the listed source IPs get the same sessions and scores as in a full
  search, with two exceptions:
  * CLUSTER needs alike sessions from at least *Settings → CLUSTER min source IPs* (3) source IPs,
    and sees only the listed ones. On the stress test day, each of two /24s lost one anomaly
    that was only a CLUSTER, because the cluster's other source IPs were outside the list.
  * A filtered search reads fewer events, so it runs as fewer time slices. In a time-sliced
    load, a session's flows after the window are counted only up to the end of its slice's
    search, so that count can differ from a full search. The count is not part of the scores.
    When the session's last flow comes no more than *Settings → Idle gap* (30 minutes) before
    that end, and the session cap has not ended the session by then, the session may still be
    running, so the count may be incomplete: the session's details say so and its evidence
    quality is rated limited. With one-hour slices (about 750
    events a second or more with the default *Events per Splunk search job*), most sessions
    are marked this way: 85 of the demo's 90 live sessions. The rating changes less, because
    one search already rates 83 of the 90 limited (see *Evidence quality* above; both computed,
    not measured in Splunk). In Splunk, a two-day test load in time slices of the default size
    marked 2,842 of its 7,546 sessions (37.7%), and in 500,000-event slices 6,004 (79.6%); the
    counts of the sessions it did not mark equalled one search's, and no count was higher. A
    filtered search marks fewer: two /24s on the stress test day marked 5 and 2 sessions where
    the full search marked 66 and 59 of the same sessions, and counted more flows after the
    window for 35 of 459 and 36 of 444 sessions.
    With the accelerated summaries, a connection that crosses a slice boundary and lasts longer
    than the slice's merge margin (an hour, less for slices under six hours) can also be one
    flow in one search and two in the other, which can change scores slightly.
* **Baseline:** leave the list empty. FortiPrint judges an external peer by how many baseline
  source IPs reached it, so in a baseline of a few source IPs most external peers look rare,
  and source IPs outside the list have no history. The Data tab marks such a baseline, and detection warns
  about it. Appending unfiltered data, or learning from an unfiltered run, makes it a full
  baseline again.
* **A baseline of one source IP's own history** works, with those warnings. Auto-tune needs
  at least 10 baseline sessions, and its button says so. Use such a baseline only for that
  source IP: on the stress test data, a one-hour unfiltered run against an 11-session baseline
  of one source IP flagged 389 of 466 sessions.
* **No baseline:** a search still loads and shows the sessions, and **Analyse** is disabled
  with the reason "Analyse needs a baseline: build or import one first."

How much faster a filtered search is depends on where it reads traffic from (*Settings → Read
traffic from*):

| Source | What Splunk reads |
|---|---|
| Raw events | Only events that hold an entry's numbers anywhere in them, not only in the source IP field (for a range, the numbers it fixes). One or a few addresses usually read far fewer events than a full search. A range reads at least the events of every address in it, and often many more. Each entry adds its own events, so a long list can read most events in the time range (measured below). This needs a base search that is a single search command once its macros are expanded, such as the shipped `fortiprint_traffic` macro: terms placed before a pipe would be tested before the pipe could create or rename `srcip`. FortiPrint asks Splunk's search parser, which starts no search. An IPv6 entry is narrowed to at most its /96, because an address's last 32 bits may be logged as a dotted IPv4 tail (`64:ff9b::192.0.2.7`), which Splunk's index lookup would miss. Not narrowed for IPv4 ranges wider than /8, or for IPv6 entries wider than /16, starting with a zero group (such as `::1`) or written with a dotted IPv4 part (such as `::ffff:192.0.2.7`). An entry with a dotted IPv4 part and a non-zero first group is still narrowed when a narrowed IPv6 entry covers it: `64:ff9b::/96`, or `64:ff9b::1` (narrowed to its /96), covers `64:ff9b::192.0.2.7`; or write it in hex (`64:ff9b::c000:207`). |
| CIM data model: events | Every event in the range: this search cannot be narrowed. It saves only the work after reading, so it is slower than a narrowed search of one or a few addresses, though faster than a full one. |
| CIM data model: accelerated summaries | Only summary rows of the listed addresses, with ranges widened to whole octets (`10.1.0.0/20` reads `10.1.*`). Not narrowed for IPv6 entries or ranges wider than /8. |

One entry that cannot be narrowed leaves the whole list unnarrowed, because narrowing to the
other entries would drop its events. When that happens, the hint under the field names the
entries and the reason, and a warning says so again when the search starts. Either way,
FortiPrint then keeps exactly the listed source IPs.

Measured with 0.3.0 with the command-line benchmark (not Splunk Web) on a test day of 5.4
million events (5.8 million read by the sliced full load, which took 127 seconds), one source IP
loaded in 4 seconds (149,000 events read) and a /24 of 444 sessions in 16 seconds (1.7 million
events read), from raw events. From the accelerated summaries it took 6 and 17 seconds, and from
the data model's events 62 seconds for one source IP. The data-model sources were not measured
again with 0.4.0.

Measured with 0.4.0 in Splunk Web on the same test day, from raw events, on a day the test
machine ran slower (the sliced full load read 5,805,922 events in 175.7 seconds): one source IP
loaded in 3.65–5.16 seconds over 7 loads and read 149,072 events (2.6%) in 2 slices.
10.20.3.0/24 loaded in 12.1 seconds (540,345 events, 9%) and 10.20.1.0/24 in 20.4 seconds
(1,705,833 events, 29%). For one source IP, a user with only the `user` role got the same
slices in about the same time. The four addresses 10.20.1.85 to 10.20.1.88 read 81,647 events,
but the /24 that holds them read 1,705,833, about 21 times more, and it brought in sessions of
239 source IPs instead of 4. A long list costs nearly as much as a full search: 36 single
addresses read 84% as many events as the full search of the day, and 82% as many as the full
five-day search (23.7 million against 28.9 million).

## Reading the CIM data model

*Settings → Read traffic from* picks where the searches read traffic:

* **Raw events** (the default): the base search, normally the `fortiprint_traffic` macro.
* **CIM data model: events** (the `datamodel` command): the raw events that the CIM Network_Traffic
  data model selects through its tags and its `cim_Network_Traffic_indexes` macro, with all
  their fields kept. It finds the same sessions as raw events, at about the same speed. Use it
  when the data model already knows where your FortiGate data is.
* **CIM data model: accelerated summaries** (`tstats`): the data model's acceleration summaries.
  It sees only the data model's fields, so it cannot tell a FortiOS session's start and
  statistics logs from its close log. FortiPrint therefore merges all logs with the same
  session id, device and addresses on the same UTC day into one flow, and adds up the
  add-on's `bytes_in` and `bytes_out`. Fingerprints are close to, but not the same as, those
  from raw events:
  * Flows are timed by Splunk's `_time`, usually whole seconds.
  * *Blocked* means the data model's `action=blocked`: policy denies and UTM blocks (web
    filter, antivirus, IPS, application control), but not ip-conn (connections that failed),
    which the add-on maps to allowed.
  * Byte totals are right when FortiOS logs per-interval byte counts (`sentdelta`,
    `rcvddelta`) on its statistics and close logs; where it logs only running totals, the
    bytes of long sessions are over-counted.
  * Long ranges are searched in slices. Each slice's search reads more on each side (an hour,
    or a sixth of the slice for short slices), so a session that crosses a slice boundary is
    still merged whole. One that lasts longer than that can become two flows there, each with
    the bytes logged on its side.

  It is not faster than raw events for FortiPrint's search: FortiPrint needs one row per
  connection, which the summaries cannot shorten. On a test instance with 0.3.0 it took about
  1.5 times as long as raw events on fully summarized data. Its jobs also used about 100–170 MB
  of the search head's temporary disk per million events, two to four times as much as raw
  events, and the role's search disk quota does not limit that disk: where the search head's
  disk is tight, lower *Settings → Events per Splunk search job*.

Both data-model sources were last measured in Splunk with 0.3.0. The 0.4.0 session lines,
which are the same for every source, were run in Splunk on raw events only.

Both data-model sources need the Splunk Common Information Model (CIM) app and the Fortinet
FortiGate Add-on for Splunk, which maps FortiGate traffic into Network_Traffic. They read
`Network_Traffic.All_Traffic` by default; another `Model.Dataset` can be set on the
**Settings** tab.

The **Filter** setting keeps only FortiGate events. Left empty, it is the `fortiprint_dm_filter`
macro, `(sourcetype="fortigate_traffic" OR sourcetype="fgt_traffic")`; edit the macro, or the
setting, if your sourcetypes differ or to add an index (`index=*` reads every event the data
model holds). It must not set `earliest` or `latest`: FortiPrint sets each search's time range. For the accelerated source, use fields
that the summaries hold: `index`, `sourcetype`, `source`, `host` or the data model's own
fields such as `All_Traffic.vendor_product`.

For the accelerated source:

* Accelerate Network_Traffic over at least the time ranges you search. A baseline usually
  needs 1–4 weeks, so the acceleration's summary range must reach that far back.
* With **Accelerated summaries only** ticked, the search reads summaries alone. Events that
  are not yet summarized, including the newest minutes, are silently left out. Summaries are
  built per index bucket, so a range that reaches past the summary range comes back partly
  summarized and looks like quiet days rather than missing ones: keep the baseline range
  inside the summary range. The time before a range must be summarized too: 30 minutes, or
  up to 75 minutes when the range starts between 23:45 and 00:30 UTC with the default session
  cap (the warning names the exact minutes). Otherwise source IPs already active then look
  like new sessions at its start; FortiPrint checks this and warns. Unticked, Splunk reads raw events for
  ranges without summaries, which is slower than either other source.
* Build the baseline and run detection from the same kind of source. FortiPrint warns when
  one came from summaries and the other from events (raw or the `datamodel` command), because
  sessions from summaries do not match sessions from events exactly. The warning stays on the
  Overview with that run, and the Data tab shows which sources built the baseline.

## Requirements

* Splunk Enterprise 10.4 or later; tested on 10.6.2 only. The app opens on a full-page view
  that uses a page template built into Splunk Web (`pages/splunk_ui_app.html`). Splunk does not
  document that template, so a future version could drop it. The *FortiPrint (classic)* view,
  at `/<locale>/app/fortiprint/fortiprint_classic`, shows the same app inside a Simple XML
  dashboard and does not need the template.
* Splunk Cloud Platform: not yet vetted. Splunk AppInspect has not been run on this package;
  only the package's own heuristic check (`npm run check` in the source) has.
* Install on search heads only.
* FortiGate traffic logs in Splunk, as raw key=value events or through the Fortinet FortiGate
  Add-on for Splunk. The search uses `srcip` or `src_ip`, `dstip` or `dest_ip`, `dstport` or
  `dest_port`, `proto`, `action` or `vendor_action`, `type`, `logid`, `eventtime` (else
  `_time`), and the `sentbyte` and `rcvdbyte` counters, read from the raw event. The
  data-model sources also need Splunk CIM and the Fortinet FortiGate Add-on (see *Reading the
  CIM data model*).
* Any role that can run searches. The app reads the user's own roles to size its searches to
  the role's search disk quota.
* A current Chrome, Edge, Firefox or Safari. The network graph needs WebGL2.

## Sizing

The search does the heavy lifting on the search head: 18–20.5 µs per event on one core in
0.4.0's one-job test runs, so a 5.4-million-event day takes about 2 minutes. Long ranges run as
several time-sliced search jobs, each sized to *Settings → Events per Splunk search job* and
capped by the role's search disk quota. For high volumes, set events per job to about a quarter
of a day's events and give the analysts' role about 90 MB of search disk quota per million
events in a job. In Splunk Web, a baseline of 18,856 sessions from 2,500 test hosts was built
and saved in 5.2 seconds, and a day of 3,770 sessions was analysed and saved in 4.1 seconds; at
20,000 hosts, detection over a whole day took about 3 minutes in the engine alone (167–170
seconds, and 225–228 on a day the test machine ran slower), so detect over a few hours at a
time. The search's memory was measured exactly with 0.4.0 (the search
process's own peak, not a sample): it peaked at 1,311–1,466 MiB on test days of 5.4–5.5 million
events, and at 974–983 MiB on half a million events. In time-sliced loads the largest job
peaked at 1,397 MiB (one day) and 1,445 MiB (five days), and at 1,263 MiB in a load by a user
with only the `user` role, whose quota keeps jobs smaller. Splunk's monitoring samples the search process about every 10 seconds, so
its figures read lower: sampled (lower bound) 937–1,078 MB for jobs whose exact peak was
1,464–1,466 MiB. A user who cannot read `_introspection` gets no samples at all. A MiB is
1,048,576 bytes; Splunk's samples are in MB as Splunk reports them.

**What the session cap costs.** On the test data the cap added about 12% more sessions for each
day after the first, one more a day for each always-on source IP: a 5-day baseline had 9.4%
more (18,856 sessions instead of 17,232). The search's exact peak on a 5.44-million-event day
was 1,464–1,466 MiB with the cap and 1,427–1,429 MiB without it. Run time with the cap was about
4–19% longer in same-session test runs (one of three interleaved one-job pairs was 10% faster),
on a machine whose load varied.

**Browser storage.** The 5-day test baseline of 2,500 hosts took 42 MiB of IndexedDB, and 60 MiB
after a detection run; its exported bundle is 37.6 MiB. At 20,000 hosts the bundle is 367.4 MiB.

**Around midnight UTC.** With the session cap (default 24 hours), source IPs that never go
quiet start a new session just after midnight UTC, and so does any activity that runs across
midnight UTC and began 15 minutes or more before it. The search jobs around midnight read up
to 90 minutes beyond their slice (45 at other times) so that these sessions come out exactly
as in one search. Under the default 100 MB quota, a load stays complete while the
traffic around midnight UTC stays below about 411 events per second (raw or data-model
events) or 390 (accelerated summaries), against 617 and 570 at other times. Above that,
FortiPrint shows Splunk's incomplete-results warning; give the role about 0.25 MB of search
disk quota per event per second at midnight UTC (250 MB for 1,000 events/s). In time zones
UTC+8 to UTC+10 midnight UTC is the morning peak. These rates are computed. In Splunk they were
checked only at about 40 events per second around midnight UTC, where every slice completed
and gave the same sessions as one search.

**Threat intel, Threat IPs and campaigns (0.5.0).** Measured on the same test data:

* **Contacts search** (one more job per live Splunk load, from raw events; *Threat
  intelligence*): on the 5.4-million-event test day, narrowed to the built-in list and 4 of your
  indicators, it took 3.0–3.3 seconds and read 6,301 events; with 500 of your indicators,
  13.1–13.4 seconds and 34,229 events. The first run as admin was slower each time (12.9 and
  17.2 seconds). A user with only the `user` role got the same rows in about the same time. The
  same day unnarrowed took 31 seconds; the CIM data model's events, which cannot be narrowed,
  were not measured. On the demo's live day it took 0.7–1.7 seconds.
* **Threat IPs:** the tiles, charts and the first page of the default view (19 and 100 rows)
  took 55 ms for 2,194 source IPs and 635 ms for 17,464 (a day of 20,000 test hosts) in the
  engine (medians), with about 3 MB and 22–25 MB more worker memory. Loading every external
  source as well (*Sources: all*) on a test day with 6 external sources gave 2,200 rows in
  48 ms.
* **Patterns:** matching every session added 2 ms to detection at 3,770 sessions and 20 ms at
  42,549.
* **Campaign history:** at its cap of 10,000 flagged sessions it is about 9 MB of JSON
  (8.75 MB measured). Saving it took 107–112 ms in Chromium, linking a run of 100 flagged
  sessions into it 0.4–0.5 seconds, and linking it again after a settings change 80 ms. The
  *Overview*'s Campaigns tile counts the history's campaigns on each visit after a run:
  0.3–0.5 seconds of engine time at the cap, after the rest of the page is shown.

## Data and privacy

* What is stored: the baseline (session fingerprints, embedding vectors and per-source-IP
  profiles, all with internal IP addresses), thresholds and settings, the last detection run,
  and your dispositions and sessions accepted as normal, in this browser's IndexedDB database
  `fortiprint:<Splunk username>`. The theme choice is kept in
  local storage (`fortiprint:theme`). Nothing is written to Splunk indexes, the KV Store or
  configuration files. The search jobs the app runs are cancelled after their results are
  read, and Splunk removes abandoned ones within minutes.
* Log files you load from disk are read in the browser and are not uploaded anywhere.
* On HTTPS the app asks the browser to keep its storage persistent once a baseline is built;
  some browsers show a prompt for this.
* That storage belongs to the Splunk Web origin (its scheme, host and port), not to this app.
  JavaScript from other apps on the same Splunk Web, and anyone using the same browser profile,
  can read it. Each Splunk user has their own database, kept apart by its name only; that is
  not access control.
* Browser tabs of the same user share that database. A settings save changes only the values
  changed on that page, and each action uses the settings as last saved in any browser tab;
  a message says when another tab changed them. After another tab changes the baseline or
  clears the data, a tab opened before cannot auto-tune, apply thresholds or keep them until
  you reload it. Labels and notes are saved one anomaly at a time, so two tabs do not erase
  each other's, and each tab shows those last saved in any tab. What you type on *Data &
  baseline* and *Settings* stays while you look at other tabs of the page; a reload drops it.
* Nothing expires on logout. Data stays until you press **Clear everything** on the
  **Vector DB** tab or clear the site data for Splunk Web.
* Over plain-HTTP Splunk Web the browser may evict that storage. Export a `.fpvdb` bundle on
  the **Vector DB** tab as a backup.
* Bundles and copied LLM prompts contain internal IP addresses, so handle them accordingly.
* Bundles and run exports (**Anomalies → Export CSV** or **Export JSON**) include your
  dispositions and their notes: a bundle carries all of them, a run export those of the run's
  sessions. Importing a bundle merges its dispositions into yours: for a session both have,
  the newer entry replaces yours.
* **Campaign history** (with *Settings → Campaigns → Keep a campaign history in this browser*
  on) is kept in the same database: the flagged sessions of each analysis (source IPs, session
  ids, start and end times, patterns, levels, shared addresses and fingerprint vectors), no
  aggregates and no edges. It stays in this browser and is not carried in bundles, so another
  browser starts with an empty history. **Clear campaign history…** or **Clear everything**
  removes it.
* **Threat intelligence.** Your indicators and ignore list are kept with the settings in this
  browser; importing a bundle or a Python state keeps this browser's lists, as it keeps the
  approved sources. A live Splunk load writes the built-in list and your indicators into its
  contacts search, so they appear in your Splunk search history and in the `_audit` index; the
  contact rows it returns are stored with the run. Nothing is sent to or fetched from a listed
  address, and nothing leaves Splunk and this browser.

## Troubleshooting

* **"No sessions found":** the shipped `fortiprint_traffic` macro names no index, so it only
  searches your role's default indexes. Add your FortiGate index to the macro (see Setup), or
  set the base search on the **Settings** tab.
* **"No sessions found" from a data-model source:** check that the data model holds your
  FortiGate traffic, for example with
  `| tstats count from datamodel=Network_Traffic.All_Traffic by index, sourcetype`, and that
  the **Filter** keeps it. With **Accelerated summaries only** ticked, the time range must be
  summarized already: see the data model's acceleration status under Settings → Data models.
* **"The baseline was built from raw events, but this data came from the accelerated data
  model" (or the reverse):** build the baseline again from the source set on the **Settings**
  tab, or switch back to the source the baseline was built from.
* **The FortiPrint page is blank or shows a template error:** this Splunk Web has no
  `pages/splunk_ui_app.html` template. Open the classic view at
  `/<locale>/app/fortiprint/fortiprint_classic` (also *FortiPrint (classic)* in the app bar of
  any other page in the app, such as Search).
* **Splunk warns that a search was finalized or hit its disk quota:** the app retries the
  slice smaller and shows Splunk's warning if that is not enough. Lower *Events per Splunk
  search job* on the **Settings** tab, or raise the role's search disk quota (see Sizing).
* **"The graph needs WebGL2":** turn on hardware acceleration in the browser, or use another
  browser. The other tabs work without it.
* **"HTTP · storage best-effort" in the header:** Splunk Web is on plain HTTP, so the browser
  may evict the stored baseline. Export a `.fpvdb` bundle on the **Vector DB** tab as a
  backup, or enable HTTPS on Splunk Web.
* **A stored baseline, bundle or run is reported as built by an older version:** rebuild the
  baseline on the **Data & baseline** tab. An older run stays viewable until then: the rebuild
  (or importing a bundle or Python state from this version) removes it, so export it first
  (**Anomalies → Export CSV** or **Export JSON**) if you need it.
* **"This browser's data was written by a newer FortiPrint":** an older version of the app
  was installed over a newer one. Install the newer version again, or replace the data: build
  a new baseline on the **Data & baseline** tab, or import a bundle or Python state from this
  version. Until then, detection, appending, auto-tune, dispositions and *accept as normal*
  are refused.
* **A threat-intel cell or tile reads "–":** its title gives the reason. "run made before
  0.5.0: re-score it on Data & baseline": re-score the run (contacts outside the analysed
  sessions then need the data loaded again). "threat intel is off": turn the built-in list on or
  add indicators in *Settings → Threat intelligence*, then re-score.
* **"Contacts search failed", "did not run" or "is off" on Data & baseline:** the listed
  addresses were matched in analysed sessions only, and the line gives the reason, for example
  "threat intel was off when the data was loaded: load the data again" or Splunk's message.
  "Contacts search is off" means it is turned off in *Settings → Threat intelligence*.
  Indicators added after a load are matched in analysed sessions only until you load the data
  again. "Session files hold no flows": a sessions file has no flows to match; load the raw logs
  instead.
* **"outbound rows cut at 20,000"** (or another kind): the contacts search found more rows of
  that kind than it keeps, usually because of a busy range in your indicators; addresses outside
  the kept rows read "not listed (analysed sessions)". Use exact addresses or a narrower range.
* **Campaigns: "The history does not hold the last analysis":** the reason follows. "it was
  made before 0.5.0 (re-score it to add it)"; "it was analysed while the history was off, or the
  history was cleared or has aged it out since": analyse or re-score it again with the history
  on; "saving it failed (…)": the browser refused to store it, usually for lack of storage
  space; the run itself is kept.
* **"Campaign history: … written by a newer FortiPrint version"**: an older version of the app
  was installed over a newer one. It neither reads nor changes that history; install the newer
  version again, or press **Clear campaign history…** to start a new one.

## Upgrading

Install the new `.spl` over the old one (**Install app from file**, with **Upgrade app**
ticked). Each version has a new `build` number in `app.conf`, so browsers fetch the new
JavaScript. Baselines stored in browsers are kept; a version that needs a rebuild says so on
the **Data & baseline** tab.

**From 0.4.x to 0.5.0 nothing needs rebuilding.** The fingerprint, the sessions, the
baselines, the thresholds and the stored formats are unchanged (format 2), and detection
flags the same sessions. A run made by 0.4.x opens: its anomalies, their assessments and the
patterns of its flagged sessions show as before, and what needs data it did not record (threat
intel, the baseline class, the patterns of unflagged sessions, its campaigns) reads "–" with the
reason "run made before 0.5.0: re-score it on Data & baseline". A re-score fills them in, compared
with the baseline and settings at re-score time;
contacts outside the analysed sessions need the data loaded again. The campaign history starts
empty and fills from the next analysis. Settings saved by 0.4.x load as they are; the new ones
take their defaults (built-in list on, contacts search on, campaign history on). If you go back
to 0.4.1, it opens a run made by 0.5.0 without the new fields: *contact with a listed address*
shows as a plain pattern line, and its CSV export lacks the new columns.

Upgrading from 0.4.0 to 0.4.1 needs no rebuild. 0.4.0 changes the fingerprint and the session rules: baselines,
bundles and Python states from older versions are refused for detection with a message until
you rebuild. A detection run made by an older version stays viewable until then; the rebuild
removes it, so export it first (**Anomalies → Export CSV** or **Export JSON**) if you need it.
After the rebuild, run **Auto-tune** and **Apply** (see *Thresholds and auto-tune*).

## Uninstall

Remove the app in **Apps → Manage Apps**, or delete `$SPLUNK_HOME/etc/apps/fortiprint`. The
app keeps nothing on the Splunk server besides its own folder and any macro you edited.
Baselines and results stay in each user's browser until they delete them: remove the
IndexedDB database `fortiprint:<username>` and the `fortiprint:theme` local storage entry,
or clear the site data for Splunk Web.

## Support

FortiPrint is developer-supported. It is not supported by Splunk or by Fortinet. The source
code, build steps and issue tracker are at <https://github.com/adamliq/App_fingerprinter>.
When you report a problem, include the app version, the Splunk version, the browser and its
version, and the text of any error message. The minified files in `appserver/static/pages`
are built from `splunk_app/src` there with `npm run package`.

## Release notes

* **0.5.1:** the *Network graph* can be filtered and saved as an image. **No rebuild is
  needed:** the engine, the stored formats and the Splunk searches are unchanged.

  * **Filter** (the row under the graph's controls): untick *Normal*, *OUTLIER* or
    *CLUSTER* to hide those sessions; untick *Internal* or *External* to hide those peers;
    tick *Listed only* to keep only peers listed by threat intel and the sessions that reached
    them; set *min flows* to hide connections with fewer flows; type a *service*: `3389/tcp`
    matches that service, `443` that port with any protocol, `udp` that protocol, and other
    text any service that contains it. A session is shown when its kind is ticked and, with a
    peer, flow or service filter set, at least one of its connections passes; a peer is
    shown when a shown session reached it; a source IP when one of its sessions is shown.
    Hidden nodes keep their place: the layout and the zoom stay, and the labels take their
    sides again among what is left. The line under the graph says "Filter shows 5 of 6
    source IPs · …". A pinned node that the filter hides is let go, and *Find* says when a
    match is hidden. *Reset filter* shows everything again. The filter is not kept when you
    leave the tab.
  * **Save image (PNG):** saves the graph as shown (zoom, filter, pinned node) as a PNG file
    1920, 3840 (4K, the default) or 7680 (8K) pixels wide, named
    `fortiprint-graph-{scope}-{yyyymmdd-hhmm}Z.png`. The graph is drawn again at that
    resolution, not scaled up from the screen. Under it are the key (with the threat-intel
    ring when a listed address is shown) and a caption: the scope, the counts shown, the
    filter, the pinned node, and the times of the detection run and of the image in UTC. If
    the browser's graphics cannot draw an image that large, the image is made as large as
    they can and a message says so. The image stays in your browser's downloads: nothing is
    sent anywhere.
  * **Splunk lookup source:** planned for 0.5.2 (it was planned for 0.5.1).

* **0.5.0:** three new tabs to investigate a run, and threat-intelligence matching. **No
  rebuild is needed:** the fingerprint, the sessions, the stored formats (format 2) and the
  detection are unchanged, so the same sessions are flagged and the false-positive rates are
  those of 0.4.1. Runs, labels and settings stored by 0.4.x load as they are.

  * **Patterns tab.** The attack-type patterns are now looked for in every analysed session.
    A session that matches a pattern but was not flagged is listed as a *pattern match, not
    flagged*: no level, no score, no assessment, never an anomaly. The tab has the library
    (flagged and not-flagged counts per pattern, its ceiling, ATT&CK id, validation step and
    what traffic logs cannot show), a chart, and the Catalogue of what FortiPrint looks for and
    cannot see. The run's CSV export gains `intel`, `patterns_not_flagged` and `campaign`
    columns.
  * **Campaigns tab.** Flagged sessions that belong together are grouped, in the run (R1, R2,
    …) and across days (K0001, …) from a campaign history kept in this browser (on by default;
    30 days, at most 10,000 flagged sessions; not in bundles). The links are the same CLUSTER,
    a shared rare address, the same source IP and pattern, and near-identical sessions with a
    shared pattern (similarity 0.95 by default); a pattern alone, a /24, time, a common address
    and a list never link, and approved sources are left out. A timeline, badges (*looks
    scheduled*, *one source, routine pattern*, *new in this run*), and marking a whole campaign
    as expected or false positive. Campaigns are display only: they change no level and flag
    nothing.
  * **Threat IPs tab.** One row per analysed source IP, every row, with its level, patterns,
    threat intel, flows, blocked share and its class against the baseline (returning, thin
    history, new, new in a known /24), 9 tiles with a second-half-against-first-half change
    rule for runs of whole days, two charts, a panel per source IP, and a second table of listed
    and rare addresses. With *Sources: all*, a control shows internal, external or all source
    IPs, and the external view shows permitted and blocked flows, permitted flows after a
    block, internal targets and services.
  * **Built-in CISA ARTEX IP indicators:** the 209 IP indicators of CISA Sigma rule 261455
    (on by default; *Settings → Threat intelligence*). They are low confidence: a match on this
    list never raises a session above *suspected* (a session that is *likely* from its own
    patterns stays likely). The 4 shared egress addresses never score, and nor does an address
    that many of your hosts use (3 or more baseline source IPs, or more than 20 or 2 % of the
    run's). Do not block on a single match: listed cloud and VPS addresses may be historical.
  * **Your indicators:** up to 500 addresses or ranges, with a label and a weight (0–100), a
    minimum weight, and an ignore list with reasons and expiry dates. A range that would match
    many of the run's addresses is not used.
  * **Contacts search:** a live Splunk load runs one more search to match every flow of the
    loaded range against the lists, also flows of sessions too short to analyse (3.0–3.3 s
    narrowed on a 5.4-million-event test day; can be turned off). Log files are matched over
    every parsed flow.
  * **Triage.** A permitted contact with a listed address that counts adds the pattern
    *contact with a listed address* to a flagged session: alone at most *possible* with a score
    of at most 2, and never a second pattern. A listed beacon destination lifts
    command-and-control, and a listed upload destination exfiltration, to *suspected*; with your
    indicators this can make a session *likely (firewall-only)*, with the built-in list it never
    does. The assessment, the recommended actions and the copied LLM prompt name the listing; AI
    involvement stays unknown. Listings never flag a session, and learning is unchanged: the run
    counts the clean sessions with a listed contact it learned.
  * **Elsewhere:** *Destinations* gains an *Intel* column and the filters `src:` and `listed`;
    the *Network graph* draws a ring around listed addresses; *Anomalies* shows a *listed* chip;
    the session panel has a *Threat intel* section and a *Patterns (not flagged)* block; the
    *Overview* gains Threat intel and Campaigns tiles.
  * **Splunk lookup source:** a CSV, KV store or Enterprise Security `ip_intel` lookup as a
    threat-intel source was planned for 0.5.1 and is now planned for **0.5.2**; 0.5.0 has the built-in list and your
    indicators only.
  * **Upgrading:** a run made by 0.4.x opens; what it did not record reads "–" until you
    re-score it. The campaign history starts empty. If you go back to 0.4.1, a 0.5.0 run opens
    without the new columns. The CSV export of a run made before 0.5.0 has no `intel`,
    `patterns_not_flagged` or `campaign` column; re-score the run to get them. In the JSON
    export, `pattern_matches[].approved` is fixed at detection: approving a source later does
    not change it.
  * **Known limits:**
    * The contacts search was measured on raw events only. Inbound contacts, the CIM data
      model and accelerated-summary contact searches were not measured in Splunk: the local
      test indexes hold no traffic from external sources, and no CIM add-on was installed.
      With accelerated summaries, IPv6 indicators are matched in analysed sessions only.
    * The same host logged in two spellings of one address (for example an IPv6 address in
      upper case one day and lower case the next) can read *new* against the baseline, or
      *not listed* on its second row.
    * The similar-sessions link (0.95) and the common-address and campaign-address rules are
      not tuned on real logs; the test data repeats the same attack every day.
    * *Permitted flows after a block* is not measured on real logs; it is a tile note and a
      column only and never scores.
    * The Splunk lookup source and the Enterprise Security `ip_intel` preset are planned for 0.5.2.

* **0.4.1:** display fixes only. **No rebuild is needed:** baselines, tuning results, runs,
  labels and settings stored by 0.4.0 load as they are, and the detection, the stored formats
  and the Splunk search are unchanged.

  * **Similarity histograms.** On *Overview* and *Vector DB*, a bin that holds one session now
    draws a bar up to the 1 line; on 0.4.0's log scale it had no height. The scale is still a
    log scale, its ticks are real counts, an empty bin draws nothing, and the tooltip reads
    "1 session" (it read "1 sessions").
  * **Anomalies table.** With a session open, the table takes the width it needs and the
    session panel the rest (at least 420 px), so at 1600 px every column is in view; *Start
    (UTC)* puts the time under the date. On a narrower window a line over the table says to
    scroll sideways and names the columns out of view. The table keeps the widest width the
    run's rows have given it, so filtering, setting a disposition or **Accept as normal**
    does not move the session panel or the filter box; in the *Disposition* column the
    *accepted* tag goes under the label when the column is too narrow for both.
  * **Session panel.** In its *Connections* table, *Sent* and *Rcvd* now come right after
    *Flows*, before *Allowed* and *Blocked*, so they stay in view in a narrow panel; the last
    column, the number of intervals between a connection's flows, is named *Intervals* (it
    was *n*).
  * **Settings.** The *Cap-boundary OUTLIER threshold* field shows its whole hint, "same as
    OUTLIER" (it was cut to "same as OUT").
  * **Labels.** The *Sessions over time* chart names its threshold lines in a key under the
    chart, not on the lines, where the label covered sessions. On the *Network graph*, each
    OUTLIER, CLUSTER and source IP label takes the side of its node (right, left, below or
    above) that covers the fewest other labels, then the fewest nodes and edges; OUTLIER and
    CLUSTER labels choose first. Where every side is taken, as in a dense *All source IPs*
    view, a label still overlaps another. Each label has a background drawn under the nodes,
    so edges no longer run through its text and it hides no node, and its text is drawn over
    the nodes, so no node covers it. The placement is done again each time the view keeps
    still, for the labels in view only; on a very large graph (several hundred labels among
    thousands of nodes and edges in view) it stops after a fixed amount of work (under 0.1 s
    in the tests), and the labels it has not reached stay on the right.
  * **Network graph Fit.** The *Fit* button zooms the graph back to show all of it. In 0.4.0
    it did nothing (it raised an error in the browser console).

* **0.4.0:** **Rebuild your baseline after upgrading,** then run **Auto-tune** and **Apply**.
  Older baselines, bundles and Python states are refused for detection with a message. An
  older run stays viewable until you rebuild, which removes it: export it first (**Anomalies →
  Export CSV** or **Export JSON**) if you need it.

  * **Session cap.** A source IP that never goes 30 minutes quiet now gets a new session just
    after midnight UTC (*Settings → Session cap*, default 24 hours), so always-on servers are
    fingerprinted too. So does any activity that runs across midnight UTC and began 15
    minutes or more before it. Search jobs around midnight UTC read up to 90 minutes beyond
    their slice (45 at other times); see *Sizing*.
  * **Cap-boundary threshold.** Sessions that start just after a session-cap boundary
    (00:00–00:30 UTC with the 24-hour cap and the default idle gap) can have their own OUTLIER
    threshold (*Settings → Detection*). Auto-tune suggests it from the baseline's own such
    sessions when there are at least 50, and tunes the OUTLIER threshold from the other
    sessions; **Apply** sets both. The *Anomalies* tab, the *Overview*'s OUTLIER tile and the
    session panel name the threshold a session was compared with. The default thresholds do
    not change: run Auto-tune and Apply (see *Thresholds and auto-tune*).
  * **Triage in five separate parts**, following the framework "Firewall IP-Based Attack
    Classification Metrics":
    * an attack assessment from attack-type signals only: no indication, possible,
      suspected, likely (firewall-only) or unknown, scored 0–10 (10 is the strongest
      firewall-only indication, never a confirmed compromise), with a qualifier per pattern:
      command-and-control, exfiltration, lateral movement and authentication abuse are at
      most *possible*;
    * execution (likely scripted, consistent with interactive, or mixed/unknown) with
      reasons;
    * evidence quality, with what this version does not check;
    * impact ("Not established by firewall logs.");
    * AI involvement ("Unknown; no corroborating evidence.").

    OUTLIER, CLUSTER and similarity no longer raise the score. ATT&CK labels are marked
    *possible*, and the valid-accounts mapping became a recommended action. The CSV export
    and the copyable LLM prompt carry the same five parts.
  * **New signals:** repeated blocked attempts, blocked admin-port attempts, broad discovery
    and repeated permitted connections to authentication ports. Admin-port fan-out now
    counts only destinations with a permitted connection, beacons now need at least one
    permitted connection, and the blocked share no longer counts connections that other
    signals already explain. "Blocked" is defined in *What FortiPrint can and cannot tell
    you*.
  * *Settings → Key signals*: the field for the share of blocked flows (the setting
    `deny_ratio`) is now named *Blocked share*, and new fields set the new signals: *Retry
    flows*, *Authentication repeats*, *Broad discovery hosts*, *Broad discovery services*
    and *Minimum timing intervals*.
  * *Settings → Internal networks* refuses an entry that is not a CIDR range, such as
    `192.168.1.256/24` or `10.0.0.0/33`, when you save. Before, such an entry was saved, and
    every search or file load then failed with "bad CIDR" or read the range wrongly
    (`10.0.0.0/33` as one address). A stored or imported list holding one is replaced by the
    default networks, with a warning that says so.
  * **New views and tools:** session measures in the session panel (including TCP and UDP
    ports per destination, direction and protocol splits), a *Destinations* tab, cluster
    evidence, analyst dispositions (true positive, false positive, expected, unknown) with an
    *Analyst validation* card and *accept as normal*, baseline percentiles next to the
    thresholds, and approved-source and asset-role annotations (findings stay scored).
  * The session panel's *Connections* table lists connections with enough flows to time
    first, then permitted ones by bytes, then blocked ones, so a scan's blocked probes no
    longer push a large transfer out of the table.
  * Texts that mean an analysed address say *source IP*, for example *Show source IP in
    graph*, *Settings → CLUSTER min source IPs* and *Rare peer limit (source IPs)* (was *Rare
    peer: max sources*). Signal texts, which the engine shares with the Python tool,
    still say *host*, for example "External peers no host in the baseline has used".
  * Warnings and errors found as the page opens (for example about stored data from another
    version) are shown together in one message, a line each.
  * Layout: the session panel's measure tables use its full width; the *Anomalies* table keeps
    the *Execution*, *Evidence*, *Start (UTC)*, *Top signal* and *Disposition* cells on one
    line; the *Network graph* node box is wider, and its *Connections* table no longer breaks
    IP addresses, session ids, flow counts or sizes across lines (a row still too wide
    scrolls sideways inside the box).
  * A refused settings save names each field as the form labels it (for example
    "Cap-boundary OUTLIER threshold must be empty or a number between -1 and 1"), and marks
    the field with a short note until you correct it or reset the form. A window longer than
    the session cap marks both fields. A number field left empty is now refused; before, it
    was saved as 0.
  * Disabled buttons on the *Data & baseline* and *Vector DB* tabs say why, beside the
    buttons and when you point at them: for example "Auto-tune needs at least 10 baseline
    sessions; this baseline has 5." *Append to baseline* is disabled for a baseline built by
    an older version, which it cannot add to. The session panel's *Save note* and *Clear* say
    why when you point at them.
  * The baseline's *Covers* range widens when clean sessions are folded in after detection
    and when sessions are accepted as normal, as with *Append to baseline*. For a baseline
    that recorded no range (an imported Python state), the range is worked out from its
    sessions' start times.
  * Accepting a session as normal into a baseline of only some source IPs adds the session's
    source IP to the baseline's *Source IPs*, as folding clean sessions in does. Undoing the
    accept takes it out again.
  * *Re-score last run* never adds clean sessions to the baseline, even with *fold clean
    sessions into the baseline* ticked. Only **Analyse** does.
  * The storage badge in the header says it counts all browser storage of this Splunk site,
    for every user of this browser, not only your FortiPrint data.
  * The hint under *Only these source IPs* says what Splunk reads: one or a few addresses
    usually read far fewer events than a full search. A range reads at least the events of
    every address in it, and often many more. Each entry adds the events that hold its
    numbers anywhere, so a long list can read most events in the time range.
  * After *Build baseline* replaces the baseline, or an import brings one whose thresholds
    were not tuned for it, the *Thresholds* card says so until you apply an auto-tune result,
    change an OUTLIER threshold in *Settings*, or press *Keep current thresholds* (which says
    why if it cannot save). With the session cap on, it also says which threshold the
    cap-boundary sessions use.
  * **Several browser tabs** (see *Data and privacy*). Settings saved in one tab are no longer
    undone by another: a save changes only the values changed on the page, each action uses
    the settings as last saved in any tab, and a message says when another tab changed them.
    After another tab changes the baseline (builds, extends or imports one, folds clean
    sessions into it or accepts a session as normal) or clears the data, a tab opened before
    cannot auto-tune, apply thresholds or keep them until you reload it, and a *Settings* save
    there that changes an OUTLIER threshold is refused. Labels and notes saved in two tabs are
    both kept; the *Anomalies* table and a session (there or on the *Embedding map*) show those
    last saved in any tab, and choosing a label keeps the saved note unless you changed the
    note box.
  * **What you type is kept.** On *Data & baseline* and *Settings*, what you type stays until
    you use or save it, also while you look at other tabs of the page; a reload drops it. A
    time range typed into *Earliest* or *Latest* is no longer put back to the previous one
    when the page updates (for example as a message disappears), so *Search Splunk* searches
    the range shown. Time ranges, source IPs and the *fold clean sessions* box you have not
    changed follow those last used in any tab. Unsaved *Settings* changes are kept when the
    page refreshes, takes over settings saved in another tab, or shows another of its tabs:
    a dot on the *Settings* tab then shows that it has changes you have not saved, until you
    save them or reset to the defaults. The dot counts the changes *Save settings* would save,
    and those it would refuse and name, such as a number field left empty. Fields that the
    source chosen under *Read traffic from* hides keep their saved values when you save, as
    before, so the dot does not count a change to one of them; *Accelerated summaries only*
    now keeps its saved value too while *CIM data model: events* is chosen (before, a change
    made to it with the accelerated summaries source chosen was saved then). When the saved
    settings change while you edit, a note lists the fields you changed whose saved values
    now differ, with those values: *Save settings* keeps yours, *Use the saved values* takes
    them. **Analyse** switches to *Overview* only if you are still on *Data & baseline* when
    detection ends.
  * Numbers typed with a decimal point are taken as typed. *Outlier percentile* and *Margin*
    on *Vector DB → Threshold tuning* were sent 10 to 100 times too large (a margin of 0.05 as
    5, a percentile of 2.5 as 52), so the suggestion was far off and *Apply suggestion* could
    be refused. *Run tuning* now refuses an empty field or one outside its range and says why,
    for example "Not tuned: Margin must be a number from 0 to 0.5 (got 0.7)". The *score ≥*
    filter on *Anomalies* keeps what you type.
  * **Long operations.** While detection or another long operation runs (a Splunk search, a
    file load, a baseline build, tuning, an import), its progress box and *Cancel* button stay
    shown when you open another tab of the page. *Network graph* and *Embedding map* wait for
    it by name, for example "Waiting for detection to finish…", and draw themselves once it
    has ended or been cancelled; they also wait for a settings save or the run's export
    ("Waiting for the run's export to finish…"). Other actions that cannot run meanwhile, such
    as *Save settings*, *Run tuning* or another **Analyse**, say which one is still running
    and are not sent; *Accept as normal* says so without asking you to confirm first. The
    message offers *Cancel* only for a Splunk search, a baseline build and detection; not for
    a graph layout or tuning, which run to their end, nor for a file load or the map, which
    it stops only in some cases.
  * **Cancel and the last step.** *Cancel* stops a Splunk search, a baseline build or
    detection until their last step, which it does not stop, so that a cancel never leaves
    half a baseline or half a run stored: putting together the sessions the searches
    returned, saving the new baseline, and detection's triage and saves (the run, and the
    clean sessions folded into the baseline). In that step the progress box shows
    "Finishing: too late to cancel" in place of *Cancel*, and the message for other actions
    does not offer *Cancel*. A cancel is seen only between batches of work, so a small
    detection, such as the demo's 90 sessions in one batch, can be past it at once. If you
    press *Cancel* too late, the page says "Too late to cancel: … was already finishing, and
    has ended. Its result is kept."
  * After *Clear last run* or *Clear everything*, a *Network graph* or *Embedding map* that
    waited for the clear says that there is nothing to show, without a red error. The
    progress box reads *Clearing local data*.
  * An *Embedding map* drawn earlier is shown again at once when you come back to its tab,
    and is drawn again once detection stores another run, also when you opened it while
    detection ran. Loading the page on the *Embedding map* tab projects the map once.
* **0.3.0:** both *Search Splunk* panels on *Data & baseline* can search only some source IPs
  and CIDR ranges (see *Searching only some source IPs*). Raw events (with a base search that
  is a single search command) then read fewer events: far fewer for one or a few addresses,
  but a range reads at least the events of every address in it, and a long list can read most
  events in the time range (measured in 0.4.0, in that section). The accelerated summaries
  read only the listed addresses' summary rows, with ranges widened to whole octets. The hint
  under the field says how each source narrows. The list is kept with the
  loaded data, the baseline and the detection run, and the Overview and Data tabs show it.
  Detection warns when the baseline was built from a source IP list. The raw-event drill-down
  search now filters after the whole base search, so a base search with pipes works there
  too. In the full-page view, only the tabs now stay at the top while scrolling (the header
  scrolls away), so they are no longer hidden when the header's badges wrap onto two lines.
* **0.2.0:** FortiPrint can read the CIM Network_Traffic data model instead of raw events,
  either as events (the `datamodel` command) or from acceleration summaries (`tstats`); choose under
  *Settings → Read traffic from* (see *Reading the CIM data model*). A new macro,
  `fortiprint_dm_filter`, keeps the data model's events to FortiGate sourcetypes. The app
  warns when the baseline and the live data were read one from summaries and the other from
  events, and when a filter for the accelerated source names fields the summaries do not hold.
  Raw events remain the default, and existing settings and baselines are kept. Also: a
  rejected settings save now says why; an appended baseline's *Covers* spans both ranges; the
  session drill-down button is *Events in Search*.
* **0.1.1:** packaging fixes from a heuristic AppInspect-style review. `app.conf` no longer
  marks setup as done or sets reload triggers for Splunk's own files, and its `build` now
  changes with each version. The classic view loads its scripts from versioned URLs, so
  upgrades reach browsers without a cache flush. The third-party notices now include every
  required licence and NOTICE text, the licence comments found in the bundled code and the
  umap-js source headers. Unused worker code is no longer bundled, nor is ECharts' toolbox,
  whose save-image fallback used an iframe; the embedding map has its own **Box select**,
  **Lasso** and **Clear selection** buttons. CSV exports
  neutralise cells that a spreadsheet would run as formulas, and imported `.fpvdb` bundles
  keep only known, well-typed settings and metadata. A search that returns no sessions points
  to the macro. The README adds troubleshooting, data requirements, sizing and storage notes.
* **0.1.0:** first release.

## Licences and trademarks

Third-party licences are listed in `THIRD-PARTY-NOTICES.txt`.

The built-in threat-intelligence list holds the IP indicators (ids `c261455:87` to
`c261455:295`) of CISA Sigma rule 261455 r1v1, "Detects ARTEX Framework IOCs and TTPs"
(TLP:CLEAR), author CISA (Cybersecurity and Infrastructure Security Agency), retrieved
2026-12-18. Indicators compiled by CISA from the sources the rule cites. TLP:CLEAR permits
disclosure. Used unmodified, with attribution. No endorsement by CISA. The full credit is in
`THIRD-PARTY-NOTICES.txt` ("Third-party data: cisa-261455").

Fortinet, FortiGate and FortiOS are trademarks of Fortinet, Inc. FortiPrint is an independent
project and is not affiliated with, sponsored by or endorsed by Fortinet. Splunk is a trademark
of Splunk LLC.
