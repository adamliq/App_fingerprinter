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
  outlier_threshold: 0.80, cluster_threshold: 0.97,
  cluster_min_hosts: 3, cluster_require_signals: true,
});

export function makeConfig(overrides = {}) {
  const cfg = { ...DEFAULT_CONFIG };
  for (const [k, v] of Object.entries(overrides || {})) if (k in cfg) cfg[k] = v;
  return cfg;
}
