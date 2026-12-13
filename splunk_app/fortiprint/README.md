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

## Setup

1. Edit the `fortiprint_traffic` macro (Settings → Advanced search → Search macros) so that it
   selects your FortiGate traffic events, for example:
   `index=firewall sourcetype IN ("fortigate_traffic", "fgt_traffic")`.
2. Open **FortiPrint** and set your internal networks on the **Settings** tab (RFC1918 by
   default).
3. On **Data & baseline**, search 1–4 weeks of history, build the baseline, then search recent
   traffic and press **Analyse**.

## Requirements

* Splunk 10.4 or later for the full-page view. The *FortiPrint (classic)* view works on
  earlier versions.
* A current Chrome, Edge, Firefox or Safari. The network graph needs WebGL2.

## Data and privacy

* Baselines and results are stored per user in this browser's IndexedDB.
* Over plain-HTTP Splunk Web the browser may evict that storage. Export a `.fpvdb` bundle on
  the **Vector DB** tab as a backup.
* Bundles and copied LLM prompts contain internal IP addresses, so handle them accordingly.

## Upgrading

After installing a new version, restart Splunk Web or visit `/<locale>/_bump` so that browsers
load the new JavaScript.

Third-party licences are listed in `THIRD-PARTY-NOTICES.txt`.
