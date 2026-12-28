"""Tunable settings. Everything here can be overridden from the CLI."""
from __future__ import annotations

import datetime
import ipaddress
import math
import re
from dataclasses import asdict, dataclass, field
from decimal import Decimal

DEFAULT_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]

# Ports whose internal-to-internal use is typical of admin work or lateral movement.
ADMIN_PORTS = {
    "22/tcp": "SSH", "23/tcp": "Telnet", "135/tcp": "RPC", "139/tcp": "NetBIOS",
    "445/tcp": "SMB", "3389/tcp": "RDP", "5985/tcp": "WinRM", "5986/tcp": "WinRM-TLS",
    "5900/tcp": "VNC", "1433/tcp": "MSSQL", "3306/tcp": "MySQL", "5432/tcp": "Postgres",
    "389/tcp": "LDAP", "636/tcp": "LDAPS", "88/tcp": "Kerberos", "161/udp": "SNMP",
}

# Ports that usually carry authentication (logons, tickets, directory binds). Like ADMIN_PORTS,
# the names say what the port usually carries: a port suggests a service, it does not establish it.
AUTH_SERVICES = {"22/tcp": "SSH", "3389/tcp": "RDP", "445/tcp": "SMB", "88/tcp": "Kerberos", "88/udp": "Kerberos",
                 "389/tcp": "LDAP", "636/tcp": "LDAPS", "5985/tcp": "WinRM", "5986/tcp": "WinRM-TLS"}


@dataclass
class Config:
    # --- sessionization: the "post-logon" analogue ---------------------------
    idle_gap: float = 1800.0       # seconds of silence that ends an activity session
    window: float = 900.0          # analyse only the first N seconds after activity resumes (0 = whole session)
    session_cap: float = 86400.0  # new session at each UTC multiple of this if the activity began >= window before (0 = off)
    min_flows: int = 5             # ignore sessions smaller than this
    internal_nets: list[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL))
    sources: str = "internal"      # which srcips to fingerprint: internal | all

    # --- key-signal thresholds (the three pillars) ---------------------------
    min_history: int = 3           # sessions needed before novelty is meaningful for a host
    rare_peer_max_sources: int = 1  # an external dst seen from < N other baseline source IPs is "rare"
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
    retry_min_flows: int = 6       # fully blocked flows on one edge => persistent_retry
    auth_repeat_flows: int = 20    # permitted flows on one authentication-port edge => auth_service_repeat
    broad_hosts: int = 10          # internal destinations each on >= broad_services services => broad_discovery
    broad_services: int = 5        # distinct non-web services per destination for broad_discovery
    min_timing_intervals: int = 5  # intervals an edge needs before its timing (mean, CV) is used

    # --- detection ------------------------------------------------------------
    # NN cosine similarity below this => OUTLIER. 0.90 matches what `tune` picks on the demo
    # (0.93) and on the 2,500-host stress set (0.91) with time-ordered baselines.
    outlier_threshold: float = 0.90
    cluster_threshold: float = 0.97   # cross-host similarity above this => CLUSTER member
    # OUTLIER threshold for cap-boundary sessions (engine.cap_boundary): with a session cap, those that start
    # less than idle_gap after a multiple of it (UTC). Most are an always-on source IP's activity cut at the
    # boundary, which resembles other sessions less than a real start does. None: they use outlier_threshold.
    cap_outlier_threshold: float | None = None
    cluster_min_hosts: int = 3        # distinct source IPs needed to call a cluster
    cluster_require_signals: bool = True  # identical *benign* fleets are not interesting
    # A cluster member's best baseline match must be below this: hosts that all do
    # something the baseline has already seen (on any host) are a fleet routine, not a
    # campaign. Without it, coincidences grow with fleet size - 245 benign CLUSTER
    # sessions a day on the 2,500-host stress set; 6 with it (splunk_app/stress/README.md).
    cluster_max_nn: float = 0.98

    # --- annotations (never change signals or scores) ------------------------
    approved_sources: list[dict] = field(default_factory=list)  # [{cidr, purpose, owner, expires}]
    asset_roles: list[dict] = field(default_factory=list)       # [{cidr, role}]

    # --- campaigns (display only; spec 3.14) -----------------------------------
    # two flagged sessions with a shared pattern link when their vectors' cosine (6 decimals) is at least this; 0 = off
    campaign_similarity: float = 0.95
    # campaign history (spec 3.15): flagged sessions kept this many UTC data days (counted from the newest one held)
    campaign_history_days: int = 30

    # --- threat intel (spec 3.2; matched after detection, never flags) ---------
    intel_builtin: bool = True        # the built-in CISA ARTEX list (fortiprint/intel)
    intel_list: list[dict] = field(default_factory=list)    # your indicators: [{entry, label, weight}]
    intel_ignore: list[dict] = field(default_factory=list)  # [{entry, reason, expires}]: shown greyed, never scored
    intel_min_weight: int = 1         # typed and lookup entries with a lower weight (none counts as 1) are not used
    intel_max_age_days: int = 0       # lookup rows older than this many days (by their time) are not used; 0 = no limit

    def to_dict(self) -> dict:
        return asdict(self)

    def validate(self) -> list[str]:
        """Problems with this config, as readable strings (empty when valid). The same
        rules and texts as validateKeys + validateCross in splunk_app/src/engine/config.js."""
        errs = []
        for k, (lo, hi, whole) in _RULES.items():
            v = getattr(self, k)
            if not (_is_num(v) and lo <= v <= hi and (not whole or v == int(v))):
                errs.append(f"{k} must be {'a whole number' if whole else 'a number'} between {js_text(lo)} and "
                            f"{'∞' if hi == math.inf else js_text(hi)} (got {js_text(v)})")
        if not isinstance(self.internal_nets, list) or not all(internal_network(n) is not None for n in self.internal_nets):
            errs.append("internal_nets must be a list of CIDR strings")
        if self.sources not in ("internal", "all"):
            errs.append('sources must be "internal" or "all"')
        if not isinstance(self.cluster_require_signals, bool):
            errs.append("cluster_require_signals must be true or false")
        co = self.cap_outlier_threshold  # empty (None) or a threshold like outlier_threshold
        if co is not None and not (_is_num(co) and -1 <= co <= 1):
            errs.append(f"cap_outlier_threshold must be empty or a number between -1 and 1 (got {js_text(co)})")
        if not isinstance(self.intel_builtin, bool):
            errs.append("intel_builtin must be true or false")
        cs = self.campaign_similarity  # 0 (off) or a cosine from 0.90 to 1
        if not (_is_num(cs) and (cs == 0 or 0.9 <= cs <= 1)):
            errs.append(f"campaign_similarity must be 0 (off) or a number between 0.9 and 1 (got {js_text(cs)})")
        for k in _LIST_RULES:
            errs.extend(_list_problems(k, getattr(self, k)))
        cap, win = self.session_cap, self.window
        if cap != 0 and (not _is_num(cap) or 86400 % cap != 0 or cap < 900
                         or (_is_num(win) and win > 0 and cap < win)):
            errs.append("session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 "
                        f"and at least the window (got {js_text(cap)})")
        return errs

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)


# Allowed values for every numeric setting: (min, max, whole number?), as RULES in config.js.
_RULES = {
    "idle_gap": (1, math.inf, False), "window": (0, math.inf, False), "min_flows": (1, math.inf, True),
    "session_cap": (0, 86400, True),
    "min_history": (0, math.inf, True), "rare_peer_max_sources": (0, math.inf, True),
    "burst_window": (0.001, math.inf, False), "burst_distinct": (1, math.inf, True),
    "sweep_hosts": (1, math.inf, True), "vscan_ports": (1, math.inf, True), "lateral_hosts": (1, math.inf, True),
    "deny_ratio": (0, 1, False), "beacon_min_flows": (2, math.inf, True), "beacon_max_cv": (0, math.inf, False),
    "upload_bytes": (0, math.inf, False), "upload_ratio": (0, math.inf, False),
    "retry_min_flows": (2, math.inf, True), "auth_repeat_flows": (2, math.inf, True),
    "broad_hosts": (2, math.inf, True), "broad_services": (2, math.inf, True),
    "min_timing_intervals": (2, math.inf, True),
    "outlier_threshold": (-1, 1, False), "cluster_threshold": (-1, 1, False), "cluster_min_hosts": (2, math.inf, True),
    "cluster_max_nn": (-1, 1, False),
    "campaign_history_days": (1, 365, True),
    "intel_min_weight": (0, 100, True), "intel_max_age_days": (0, 3650, True),
}


def _is_num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _js_number(x: float) -> str:
    """A number as JavaScript's String(x) writes it: the shortest digits that read back as x (as repr),
    without ".0", in exponent form from 1e21 and below 1e-6, and NaN, Infinity, -Infinity."""
    if math.isnan(x):
        return "NaN"
    if math.isinf(x):
        return "Infinity" if x > 0 else "-Infinity"
    if x == 0:
        return "0"
    if x < 0:
        return "-" + _js_number(-x)
    _, digits, exp = Decimal(repr(x)).as_tuple()
    ds = "".join(map(str, digits)).rstrip("0")
    exp += len(digits) - len(ds)
    k, n = len(ds), exp + len(ds)  # x = ds × 10^(n - k)
    if k <= n <= 21:
        return ds + "0" * (n - k)
    if 0 < n <= 21:
        return ds[:n] + "." + ds[n:]
    if -6 < n <= 0:
        return "0." + "0" * -n + ds
    e = n - 1
    return ds[0] + ("." + ds[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))


def js_text(v) -> str:
    """A value as a JavaScript template literal (`${v}`) writes it, so the CLI's texts match the browser's:
    1000 for 1000.0, 1e+21, NaN, Infinity, true, null, and a list as its items joined by commas."""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        try:
            v = float(v)  # JavaScript has only doubles
        except OverflowError:
            return "Infinity" if v > 0 else "-Infinity"
    if isinstance(v, float):
        return _js_number(v)
    if isinstance(v, list):
        return ",".join("" if x is None else js_text(x) for x in v)
    return str(v)


# The whitespace the annotation lists ignore around a CIDR and that does not count as text: ASCII only, because
# str.strip() and JS String.trim() strip different Unicode characters (SPACE in config.js).
SPACE = " \t\n\r\f\v"


def entry_network(cidr):
    """An approved-source or asset-role CIDR ("address" or "address/length") as an ip_network, else None
    (net.js cidrEntry: ASCII whitespace around it ignored, no zone id, a prefix length of ASCII digits,
    host bits allowed)."""
    if not isinstance(cidr, str):
        return None
    c = cidr.strip(SPACE)
    addr, slash, plen = c.partition("/")
    if "%" in addr or (slash and not (plen.isascii() and plen.isdigit())):
        return None
    try:
        return ipaddress.ip_network(c, strict=False)
    except ValueError:
        return None


# The annotation lists: the most entries each may hold and the longest texts (LIST_LIMITS in config.js).
LIST_LIMITS = {"approved_sources": 500, "asset_roles": 2000, "intel_list": 500, "intel_ignore": 500}
_TEXT_MAX = {"purpose": 100, "owner": 100, "role": 60}


def _is_day(s) -> bool:
    """"YYYY-MM-DD" naming a real calendar day."""
    if not isinstance(s, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", s):
        return False
    try:
        datetime.date.fromisoformat(s)
        return True
    except ValueError:
        return False


def _is_text(v) -> bool:
    return isinstance(v, str) and v.strip(SPACE) != ""


def _not_a_cidr(c) -> str:
    """The reason for an unusable CIDR: the value itself only when it is a string, so both engines print the same."""
    return f"not a CIDR: {c}" if isinstance(c, str) else "a CIDR string is required"


def _approved_source_problem(e) -> str:
    if not isinstance(e, dict):
        return "not an object"
    if entry_network(e.get("cidr")) is None:
        return _not_a_cidr(e.get("cidr"))
    if not _is_text(e.get("purpose")) or not _is_text(e.get("owner")):
        return "purpose and owner are required"
    # lengths in code points (Unicode characters), as config.js counts them
    if len(e["purpose"]) > _TEXT_MAX["purpose"] or len(e["owner"]) > _TEXT_MAX["owner"]:
        return "purpose and owner can be at most 100 characters"
    if "expires" in e and e["expires"] != "" and not _is_day(e["expires"]):
        return "expiry must be YYYY-MM-DD"
    return ""


def _asset_role_problem(e) -> str:
    if not isinstance(e, dict):
        return "not an object"
    if entry_network(e.get("cidr")) is None:
        return _not_a_cidr(e.get("cidr"))
    if not _is_text(e.get("role")):
        return "a role is required"
    if len(e["role"]) > _TEXT_MAX["role"]:
        return "a role can be at most 60 characters"
    return ""


# why a stored entry is not usable, or "" (the same texts as LIST_RULES in config.js)
_LIST_RULES = {"approved_sources": _approved_source_problem, "asset_roles": _asset_role_problem,
               # the threat-intel lists (spec 3.2.4; their rules and texts live with the entries)
               "intel_list": lambda e: _intel_entries().intel_list_problem(e),
               "intel_ignore": lambda e: _intel_entries().ignore_problem(e)}


def _intel_entries():
    from .intel import entries
    return entries


def _list_problems(k: str, v) -> list[str]:
    if not isinstance(v, list):
        return [f"{k} must be a list"]
    errs = []
    if len(v) > LIST_LIMITS[k]:
        errs.append(f"{k} can hold at most {LIST_LIMITS[k]} entries (got {len(v)})")
    bad = [(i + 1, why) for i, e in enumerate(v) if (why := _LIST_RULES[k](e))]
    if bad:
        more = f" (and {len(bad) - 1} more invalid {'entry' if len(bad) == 2 else 'entries'})" if len(bad) > 1 else ""
        errs.append(f"{k} entry {bad[0][0]}: {bad[0][1]}{more}")
    return errs


def internal_network(n):
    """An internal network (Config.internal_nets) as an ip_network, else None: a CIDR as entry_network reads it, with
    nothing around it (net.js internalNet). Netmask forms ("10.0.0.0/255.0.0.0") and zone ids, which ip_network
    alone accepts, are refused, so both engines read the same ranges."""
    return entry_network(n) if isinstance(n, str) and n == n.strip(SPACE) else None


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
