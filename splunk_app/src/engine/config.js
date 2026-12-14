// Mirrors fortiprint/config.py. Keep the two in sync (tests/test_js_parity.py checks).
export const DEFAULT_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"];

export const ADMIN_PORTS = {
  "22/tcp": "SSH", "23/tcp": "Telnet", "135/tcp": "RPC", "139/tcp": "NetBIOS",
  "445/tcp": "SMB", "3389/tcp": "RDP", "5985/tcp": "WinRM", "5986/tcp": "WinRM-TLS",
  "5900/tcp": "VNC", "1433/tcp": "MSSQL", "3306/tcp": "MySQL", "5432/tcp": "Postgres",
  "389/tcp": "LDAP", "636/tcp": "LDAPS", "88/tcp": "Kerberos", "161/udp": "SNMP",
};

export const DEFAULT_CONFIG = Object.freeze({
  // sessionization (the "post-logon" analogue)
  idle_gap: 1800, window: 900, min_flows: 5,
  internal_nets: DEFAULT_INTERNAL, sources: "internal",
  // key-signal thresholds
  min_history: 3, rare_peer_max_sources: 1,
  burst_window: 10, burst_distinct: 20,
  sweep_hosts: 15, vscan_ports: 15, lateral_hosts: 5,
  deny_ratio: 0.30, beacon_min_flows: 6, beacon_max_cv: 0.10,
  upload_bytes: 100_000_000, upload_ratio: 10,
  // detection
  outlier_threshold: 0.90, cluster_threshold: 0.97, // see config.py
  cluster_min_hosts: 3, cluster_require_signals: true, cluster_max_nn: 0.98,
});

export function makeConfig(overrides = {}) {
  const cfg = { ...DEFAULT_CONFIG };
  // own keys only: "__proto__", "constructor" etc. in an imported bundle must not reach cfg
  for (const [k, v] of Object.entries(overrides || {})) if (Object.hasOwn(DEFAULT_CONFIG, k)) cfg[k] = v;
  return cfg;
}

// Allowed values for every numeric setting: [min, max, integer?]. A NaN or
// out-of-range value (e.g. an applied tune result on a one-host baseline, or
// a hand-edited bundle) would otherwise silently disable a detector.
const RULES = {
  idle_gap: [1, Infinity], window: [0, Infinity], min_flows: [1, Infinity, true],
  min_history: [0, Infinity, true], rare_peer_max_sources: [0, Infinity, true],
  burst_window: [0.001, Infinity], burst_distinct: [1, Infinity, true],
  sweep_hosts: [1, Infinity, true], vscan_ports: [1, Infinity, true], lateral_hosts: [1, Infinity, true],
  deny_ratio: [0, 1], beacon_min_flows: [2, Infinity, true], beacon_max_cv: [0, Infinity],
  upload_bytes: [0, Infinity], upload_ratio: [0, Infinity],
  outlier_threshold: [-1, 1], cluster_threshold: [-1, 1], cluster_min_hosts: [2, Infinity, true],
  cluster_max_nn: [-1, 1],
};

/** Problems with a config, as readable strings (empty when valid). */
export function validateConfig(cfg) {
  const errs = [];
  for (const [k, [lo, hi, int]] of Object.entries(RULES)) {
    const v = cfg[k];
    if (typeof v !== "number" || !Number.isFinite(v) || v < lo || v > hi || (int && !Number.isInteger(v))) {
      errs.push(`${k} must be ${int ? "a whole number" : "a number"} between ${lo} and ${hi === Infinity ? "∞" : hi} (got ${v})`);
    }
  }
  if (!Array.isArray(cfg.internal_nets) || cfg.internal_nets.some((n) => typeof n !== "string")) errs.push("internal_nets must be a list of CIDR strings");
  if (!["internal", "all"].includes(cfg.sources)) errs.push('sources must be "internal" or "all"');
  if (typeof cfg.cluster_require_signals !== "boolean") errs.push("cluster_require_signals must be true or false");
  return errs;
}

/** makeConfig, but any invalid stored value falls back to its default. */
export function sanitizeConfig(overrides = {}) {
  const cfg = makeConfig(overrides);
  for (const k of Object.keys(DEFAULT_CONFIG)) {
    if (validateConfig({ ...DEFAULT_CONFIG, [k]: cfg[k] }).length) cfg[k] = DEFAULT_CONFIG[k];
  }
  return cfg;
}
