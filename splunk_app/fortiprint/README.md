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
   `index=firewall sourcetype IN ("fortigate_traffic", "fgt_traffic")`.
2. Open **FortiPrint** and set your internal networks on the **Settings** tab. By default
   they are the RFC 1918 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) plus
   100.64.0.0/10 (carrier-grade NAT) and fc00::/7 (IPv6 unique local). Only hosts in these
   ranges are fingerprinted.
3. On **Data & baseline**, search 1–4 weeks of history, build the baseline, then search recent
   traffic and press **Analyse**.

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
  `_time`), and the `sentbyte` and `rcvdbyte` counters, read from the raw event.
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
