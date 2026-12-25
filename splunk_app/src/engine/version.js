// Product and data-format versions, mirroring fortiprint/version.py.
//
// FORMAT_VERSION is the fingerprint/session format. Format 2: sessions are cut with the
// session cap, the fingerprint v2 signals and features are used, and triage has five parts.
// Format 1 is everything written by 0.3.0 or older: aggregates with v: 1, and baselines,
// collections, bundles, runs and Python states without a format_version field. Old and new
// fingerprints cannot be compared, so data in another format is refused or flagged on load.
export const FORMAT_VERSION = 2;
export const APP_VERSION = "0.4.0";

/** The format a stored object (baseline info, run, bundle meta, Python state) was written in: 1 when it does not say. */
export const formatOf = (x) => (Number.isInteger(x?.format_version) ? x.format_version : 1);
