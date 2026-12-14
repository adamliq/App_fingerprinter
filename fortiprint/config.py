"""Tunable settings. Everything here can be overridden from the CLI."""
from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field

DEFAULT_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]

# Ports whose internal-to-internal use is typical of admin work or lateral movement.
ADMIN_PORTS = {
    "22/tcp": "SSH", "23/tcp": "Telnet", "135/tcp": "RPC", "139/tcp": "NetBIOS",
    "445/tcp": "SMB", "3389/tcp": "RDP", "5985/tcp": "WinRM", "5986/tcp": "WinRM-TLS",
    "5900/tcp": "VNC", "1433/tcp": "MSSQL", "3306/tcp": "MySQL", "5432/tcp": "Postgres",
    "389/tcp": "LDAP", "636/tcp": "LDAPS", "88/tcp": "Kerberos", "161/udp": "SNMP",
}


@dataclass
class Config:
    # --- sessionization: the "post-logon" analogue ---------------------------
    idle_gap: float = 1800.0       # seconds of silence that ends an activity session
    window: float = 900.0          # analyse only the first N seconds after activity resumes (0 = whole session)
    min_flows: int = 5             # ignore sessions smaller than this
    internal_nets: list[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL))
    sources: str = "internal"      # which srcips to fingerprint: internal | all

    # --- key-signal thresholds (the three pillars) ---------------------------
    min_history: int = 3           # sessions needed before novelty is meaningful for a host
    rare_peer_max_sources: int = 1  # an external dst seen from <= N baseline hosts is "rare"
    burst_window: float = 10.0     # seconds
    burst_distinct: int = 20       # distinct dsts within burst_window => machine-speed fan-out
    sweep_hosts: int = 15          # distinct dsts on one service => horizontal sweep
    vscan_ports: int = 15          # distinct ports on one dst => vertical scan
    lateral_hosts: int = 5         # internal hosts reached on admin ports => lateral fan-out
    deny_ratio: float = 0.30       # blocked/total flows
    beacon_min_flows: int = 6
    beacon_max_cv: float = 0.10    # coefficient of variation of inter-arrival times
    upload_bytes: int = 100_000_000
    upload_ratio: float = 10.0     # sent/rcvd to an external peer

    # --- detection ------------------------------------------------------------
    # NN cosine similarity below this => OUTLIER. 0.90 matches what `tune` picks on the demo
    # (0.93) and on the 2,500-host stress set (0.91) with time-ordered baselines.
    outlier_threshold: float = 0.90
    cluster_threshold: float = 0.97   # cross-host similarity above this => CLUSTER member
    cluster_min_hosts: int = 3        # distinct source IPs needed to call a cluster
    cluster_require_signals: bool = True  # identical *benign* fleets are not interesting
    # A cluster member's best baseline match must be below this: hosts that all do
    # something the baseline has already seen (on any host) are a fleet routine, not a
    # campaign. Without it, coincidences grow with fleet size - 245 benign CLUSTER
    # sessions a day on the 2,500-host stress set; 6 with it (splunk_app/stress/README.md).
    cluster_max_nn: float = 0.98

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)


class NetClassifier:
    def __init__(self, nets: list[str]):
        self.nets = [ipaddress.ip_network(n, strict=False) for n in nets]
        self._cache: dict[str, bool] = {}

    def is_internal(self, ip: str) -> bool:
        r = self._cache.get(ip)
        if r is None:
            try:
                a = ipaddress.ip_address(ip)
                r = any(a in n for n in self.nets)
            except ValueError:
                r = False
            self._cache[ip] = r
        return r


def subnet_of(ip: str) -> str:
    """/24 for IPv4, /64 for IPv6 - used as a coarse 'neighbourhood' token."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    plen = 24 if a.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{plen}", strict=False))
