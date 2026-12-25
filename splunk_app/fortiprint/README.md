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
  means good within those checks.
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
  * CLUSTER needs alike sessions from at least *Settings → CLUSTER min hosts* (3) source IPs,
    and sees only the listed ones.
  * A filtered search reads fewer events, so it runs as fewer time slices. In a time-sliced
    load, a session's flows after the window are counted only up to the end of its slice's
    search, so that count can differ from a full search. The count is not part of the scores.
    When the session's last flow comes no more than *Settings → Idle gap* (30 minutes) before
    that end, the session may still be running, so the count may be incomplete: the session's
    details say so and its evidence quality is rated limited. With one-hour slices (about 750
    events a second or more with the default *Events per Splunk search job*), most sessions
    are marked this way: 85 of the demo's 90 live sessions (computed, not measured in Splunk).
    With the accelerated summaries, a connection that crosses a slice boundary and lasts longer
    than the slice's merge margin (an hour, less for slices under six hours) can also be one
    flow in one search and two in the other, which can change scores slightly.
* **Baseline:** leave the list empty. FortiPrint judges an external peer by how many baseline
  source IPs reached it, so in a baseline of a few source IPs most external peers look rare,
  and source IPs outside the list have no history. The Data tab marks such a baseline, and detection warns
  about it. Appending unfiltered data, or learning from an unfiltered run, makes it a full
  baseline again.

How much faster a filtered search is depends on where it reads traffic from (*Settings → Read
traffic from*):

| Source | What Splunk reads |
|---|---|
| Raw events | Only events that contain the listed addresses anywhere in them (for a range, the parts of the address it fixes), so usually far fewer. This needs a base search that is a single search command once its macros are expanded, such as the shipped `fortiprint_traffic` macro: terms placed before a pipe would be tested before the pipe could create or rename `srcip`. FortiPrint asks Splunk's search parser, which starts no search. An IPv6 entry is narrowed to at most its /96, because an address's last 32 bits may be logged as a dotted IPv4 tail (`64:ff9b::192.0.2.7`), which Splunk's index lookup would miss. Not narrowed for IPv4 ranges wider than /8, or for IPv6 entries wider than /16, starting with a zero group (such as `::1`) or written with a dotted IPv4 part (such as `::ffff:192.0.2.7`). An entry with a dotted IPv4 part and a non-zero first group is still narrowed when a narrowed IPv6 entry covers it: `64:ff9b::/96`, or `64:ff9b::1` (narrowed to its /96), covers `64:ff9b::192.0.2.7`; or write it in hex (`64:ff9b::c000:207`). |
| CIM data model: events | Every event in the range: this search cannot be narrowed. It saves only the work after reading, so it is much slower than a narrowed search, though faster than a full one. |
| CIM data model: accelerated summaries | Only summary rows of the listed addresses, with ranges widened to whole octets (`10.1.0.0/20` reads `10.1.*`). Not narrowed for IPv6 entries or ranges wider than /8. |

One entry that cannot be narrowed leaves the whole list unnarrowed, because narrowing to the
other entries would drop its events. When that happens, the hint under the field names the
entries and the reason, and a warning says so again when the search starts. Either way,
FortiPrint then keeps exactly the listed source IPs.

Measured with 0.3.0 on a test day of 5.4 million events (5.8 million read by the sliced full
load, which took 127 seconds), one source IP loaded in 4 seconds (149,000 events read) and a /24
of 444 sessions in 16 seconds (1.7 million events read), from raw events. From the accelerated summaries it took 6
and 17 seconds, and from the data model's events 62 seconds for one source IP.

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
  connection, which the summaries cannot shorten. On a test instance it took about 1.5 times
  as long as raw events on fully summarized data. Its jobs also used about 100–170 MB of the
  search head's temporary disk per million events, two to four times as much as raw events,
  and the role's search disk quota does not limit that disk: where the search head's disk is
  tight, lower *Settings → Events per Splunk search job*.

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
* Splunk Cloud Platform: not yet vetted. Splunk AppInspect has not been run on this package.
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

The search does the heavy lifting on the search head: about 20 µs per event on one core, so a
5-million-event day takes about 2 minutes, with search memory flat at about 1–1.2 GB. Long
ranges run as several time-sliced search jobs, each sized to *Settings → Events per Splunk
search job* and capped by the role's search disk quota. For high volumes, set events per job
to about a quarter of a day's events and give the analysts' role about 90 MB of search disk
quota per million events in a job. In the browser, a 17,000-session baseline builds in about
2 seconds; at 20,000 hosts, detection over a whole day takes a few minutes, so detect over a
few hours at a time. These figures were measured with 0.3.0, before the session cap.

**Around midnight UTC.** With the session cap (default 24 hours), source IPs that never go
quiet start a new session just after midnight UTC, and so does any activity that runs across
midnight UTC and began 15 minutes or more before it. The search jobs around midnight read up
to 90 minutes beyond their slice (45 at other times) so that these sessions come out exactly
as in one search. Under the default 100 MB quota, a load stays complete while the
traffic around midnight UTC stays below about 411 events per second (raw or data-model
events) or 390 (accelerated summaries), against 617 and 570 at other times. Above that,
FortiPrint shows Splunk's incomplete-results warning; give the role about 0.25 MB of search
disk quota per event per second at midnight UTC (250 MB for 1,000 events/s). In time zones
UTC+8 to UTC+10 midnight UTC is the morning peak.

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
  can read it. The Splunk username in the database name keeps users apart; it is not access
  control.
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
the **Data & baseline** tab. 0.4.0 changes the fingerprint and the session rules: baselines,
bundles and Python states from older versions are refused for detection with a message until
you rebuild. A detection run made by an older version stays viewable until then; the rebuild
removes it, so export it first (**Anomalies → Export CSV** or **Export JSON**) if you need it.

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

* **0.4.0:** **Rebuild your baseline after upgrading.** Older baselines, bundles and Python
  states are refused for detection with a message. An older run stays viewable until you
  rebuild, which removes it: export it first (**Anomalies → Export CSV** or **Export JSON**)
  if you need it.

  * **Session cap.** A source IP that never goes 30 minutes quiet now gets a new session just
    after midnight UTC (*Settings → Session cap*, default 24 hours), so always-on servers are
    fingerprinted too. So does any activity that runs across midnight UTC and began 15
    minutes or more before it. Search jobs around midnight UTC read up to 90 minutes beyond
    their slice (45 at other times); see *Sizing*.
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
    *possible*, and the valid-accounts mapping became a recommended action.
  * **New signals:** repeated blocked attempts, blocked admin-port attempts, broad discovery
    and repeated permitted connections to authentication ports. Admin-port fan-out now
    counts only destinations with a permitted connection, beacons now need at least one
    permitted connection, and the blocked share no longer repeats what a scan already
    shows. "Blocked" is defined in *What FortiPrint can and cannot tell you*.
  * **New views and tools:** session measures in the session panel (including TCP and UDP
    ports per destination, direction and protocol splits), a *Destinations* tab, cluster
    evidence, analyst dispositions (true positive, false positive, expected, unknown) with an
    *Analyst validation* card and *accept as normal*, baseline percentiles next to the
    thresholds, and approved-source and asset-role annotations (findings stay scored).
  * The CSV export and the copyable LLM prompt carry the same five parts.
* **0.3.0:** both *Search Splunk* panels on *Data & baseline* can search only some source IPs
  and CIDR ranges (see *Searching only some source IPs*). Raw events (with a base search that
  is a single search command) and the accelerated summaries then read far fewer events; the
  hint under the field says how each source narrows. The list is kept with the loaded data,
  the baseline and the detection run, and the Overview and Data tabs show it. Detection warns
  when the baseline was built from a source IP list. The raw-event drill-down search now
  filters after the whole base search, so a base search with pipes works there too. In the
  full-page view, only the tabs now stay at the top while scrolling (the header scrolls away),
  so they are no longer hidden when the header's badges wrap onto two lines.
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
