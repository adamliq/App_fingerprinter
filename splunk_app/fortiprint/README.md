# FortiPrint

FortiPrint detects compromised hosts and credentials in FortiGate traffic logs. It cuts traffic
into per-host activity sessions and fingerprints the first 15 minutes of each, from IP
interactions only. It then embeds the fingerprints and compares them with a baseline in a
vector database. It reports two kinds of finding:

* **OUTLIER:** a session unlike anything seen before.
* **CLUSTER:** near-identical sessions from three or more hosts.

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
   100.64.0.0/10 (carrier-grade NAT) and fc00::/7 (IPv6 unique local). Only hosts in these
   ranges are fingerprinted.
3. On **Data & baseline**, search 1–4 weeks of history, build the baseline, then search recent
   traffic and press **Analyse**.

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
  inside the summary range. The 30 minutes before a range must be summarized too, or hosts
  already active then look like new sessions at its start; FortiPrint checks this and warns. Unticked, Splunk reads raw events for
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
few hours at a time.

## Data and privacy

* What is stored: the baseline (session fingerprints, embedding vectors and per-host profiles,
  all with internal IP addresses), thresholds and settings, and the last detection run, in this
  browser's IndexedDB database `fortiprint:<Splunk username>`. The theme choice is kept in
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
* **A stored baseline is reported as built by an older version:** rebuild it on the
  **Data & baseline** tab.

## Upgrading

Install the new `.spl` over the old one (**Install app from file**, with **Upgrade app**
ticked). Each version has a new `build` number in `app.conf`, so browsers fetch the new
JavaScript. Baselines stored in browsers are kept; a version that needs a rebuild says so on
the **Data & baseline** tab.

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
