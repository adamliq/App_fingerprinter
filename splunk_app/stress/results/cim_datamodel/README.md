# CIM Network_Traffic data model: raw results

These are the raw results behind [section 7 of the stress README](../../README.md#7-reading-through-the-cim-network_traffic-data-model).

* `measure/summary_all.txt`, `summary_ipconn.txt`, `summary_noise.txt`: the variant tables,
  made by `compare.mjs`.
* `measure/nn_diff_*.txt`: session-by-session score changes, made by `nn_diff.mjs`.
* `measure/<variant>/` holds one variant's files:
  * `analysis.json`, `engine.json` and `anomalies.jsonl`: detection results;
  * `nn.json.gz`: every live session's score;
  * `filter.log`: the filter's counters per day;
  * `run.log`: timings;
  * `truth.json`: the planted attacks.

  The day files are not kept; `json_sha256.txt` lists their hashes.
* `probe/`: a first look at the generator's output (log types and actions on the live day).
* `verify_measure/`: an independent checker's re-runs and audits of the measurements.
* `workflow/`: the research and verification reports.
  * `research_cim.json` and `research_addon.json` cover CIM and the Fortinet add-on.
  * `verify_*.json` give a verdict on each claim, with corrections.
  * The `scratch/...` paths in these files point to working folders that were not kept.
