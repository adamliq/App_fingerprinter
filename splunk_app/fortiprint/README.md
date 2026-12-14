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
2. Open **FortiPrint** and set your internal networks on the **Settings** tab (RFC1918 by
   default).
3. On **Data & baseline**, search 1–4 weeks of history, build the baseline, then search recent
   traffic and press **Analyse**.

## Requirements

* Splunk Enterprise 10.4 or later; tested on 10.6.2. The app opens on a full-page view that
  uses Splunk Web's built-in page template, which arrived in 10.4. *FortiPrint (classic)* in
  the app bar shows the same app inside a Simple XML dashboard, as a fallback.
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

* Baselines and results are stored per user in this browser's IndexedDB.
* That storage belongs to the Splunk Web origin (its scheme, host and port), not to this app.
  JavaScript from other apps on the same Splunk Web, and anyone using the same browser profile,
  can read it. The Splunk username in the database name keeps users apart; it is not access
  control.
* Nothing expires on logout. Data stays until you press **Clear everything** on the
  **Vector DB** tab or clear the site data for Splunk Web.
* Over plain-HTTP Splunk Web the browser may evict that storage. Export a `.fpvdb` bundle on
  the **Vector DB** tab as a backup.
* Bundles and copied LLM prompts contain internal IP addresses, so handle them accordingly.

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

The source code, build steps and issue tracker are at
<https://github.com/adamliq/App_fingerprinter>. The minified files in `appserver/static/pages`
are built from `splunk_app/src` there with `npm run package`.

## Release notes

* **0.1.1:** packaging fixes from a heuristic AppInspect-style review. `app.conf` no longer
  marks setup as done or sets reload triggers for Splunk's own files, and its `build` now
  changes with each version. The classic view loads its scripts from versioned URLs, so
  upgrades reach browsers without a cache flush. The third-party notices now include every
  required licence and NOTICE text. Unused worker code is no longer bundled. CSV exports
  neutralise cells that a spreadsheet would run as formulas, and imported `.fpvdb` bundles
  keep only known, well-typed settings and metadata.
* **0.1.0:** first release.

## Licences

Third-party licences are listed in `THIRD-PARTY-NOTICES.txt`.
