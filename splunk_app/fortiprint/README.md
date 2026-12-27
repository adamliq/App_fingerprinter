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

Everything after the search runs in your browser: the engine, the vector database (IndexedDB),
the detection and the graphs. The app has no server-side code, scripted inputs, KV Store
collections or external network calls.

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
  needs endpoint, identity or other evidence to confirm.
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

Three rules apply everywhere:

* **Allowed is not success.** An allowed flow shows that the policy permitted it, not that
  a connection, logon or exploit succeeded.
* **Blocked is not intent.** Blocked means the firewall action was deny, drop, reject or
  blocked; on raw and data-model events also ip-conn (no reply); on accelerated summaries
  the data model's blocked (policy denies and UTM blocks). A blocked count is not a count
  of policy denies, and a blocked attempt can be a misconfiguration.
* **An IP address is not a person or device.** DHCP, NAT, VPN pools, VDI and proxies change
  who is behind an address. Identify the device and user at the session's start (DHCP,
  VPN, NAC, AD or FSSO logs) before acting.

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

## Upgrading

Install the new `.spl` over the old one (**Install app from file**, with **Upgrade app**
ticked). Each version has a new `build` number in `app.conf`, so browsers fetch the new
JavaScript. Baselines stored in browsers are kept; a version that needs a rebuild says so on
the **Data & baseline** tab. Upgrading from 0.4.0 to 0.4.1 needs no rebuild. 0.4.0 changes the fingerprint and the session rules: baselines,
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

Fortinet, FortiGate and FortiOS are trademarks of Fortinet, Inc. FortiPrint is an independent
project and is not affiliated with, sponsored by or endorsed by Fortinet. Splunk is a trademark
of Splunk LLC.
