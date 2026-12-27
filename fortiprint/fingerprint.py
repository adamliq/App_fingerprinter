"""Signal-amplified session fingerprints.

The lesson from PLoB: a plain summary of activity makes a malicious session
look like any other session that uses the same common services. So we first
compute *Key Signals* along three pillars and put them at the front of the
fingerprint (and give them heavy weight in the token vector):

* Novelty   - peers / services / subnets this host has never used; destinations
              no other host in the estate has ever contacted.
* Pace      - machine-speed fan-out bursts; metronomic (beacon-like) timing;
              repeated blocked attempts.
* Structure - horizontal sweeps, vertical scans, broad discovery, permitted and
              blocked admin-port fan-out, repeated permitted connections to
              authentication ports, high blocked shares, lopsided uploads.

A signal reads only what a firewall log shows: ports suggest services, they do
not establish them, and a permitted flow is not a successful logon.

Fingerprints are computed from ``SessionAgg`` edge aggregates only, and every
ordering is explicit, so the JavaScript port in ``splunk_app/`` produces the
same text, tokens and vectors (see tests/test_js_parity.py).
"""
from __future__ import annotations

import ipaddress
import math
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .aggregate import SessionAgg, aggregate
from .baseline import ProfileStore
from .config import ADMIN_PORTS, AUTH_SERVICES, Config, NetClassifier, subnet_of
from .sessionize import Session

# Services where many distinct peers are normal (web, DNS, NTP).
SWEEP_EXEMPT = ("53/udp", "443/tcp", "80/tcp", "123/udp")
SEVERITY_WEIGHT = {1: 2.0, 2: 4.0, 3: 6.0}
IRREGULAR_CV = 0.5  # an edge whose interval CV is at least this has irregular timing


@dataclass
class Signal:
    pillar: str     # novelty | pace | structure
    kind: str       # machine-readable, e.g. horizontal_sweep
    severity: int   # 1 (weak) .. 3 (strong)
    text: str       # human-readable, goes into the fingerprint
    details: list[str] = field(default_factory=list)  # e.g. peers involved (display only)
    tags: list[str] = field(default_factory=list)     # services involved (become embedding tokens)


@dataclass
class Fingerprint:
    session_id: str
    entity: str
    start: float
    end: float
    features: dict
    signals: list[Signal]
    text: str
    tokens: dict[str, float]   # weighted tokens for the local hashing embedder

    def to_dict(self) -> dict:
        return asdict(self)


def _bucket(x: float) -> str:
    """log2 bucket so counts compare loosely (12 and 14 match, 12 and 200 do not)."""
    if x <= 0:
        return "0"
    return str(int(math.log2(x + 1)))


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.0f}PB"


def _short_list(items, n=5) -> str:
    items = list(items)
    s = ", ".join(items[:n])
    return s + (f" (+{len(items) - n} more)" if len(items) > n else "")


def _proto_of(svc: str) -> str:
    """tcp | udp | icmp | other, from a service key such as '445/tcp' or 'icmp'."""
    if svc in ("icmp", "icmp6"):
        return "icmp"
    p = svc.split("/", 1)[1] if "/" in svc else ""
    return p if p in ("tcp", "udp") else "other"


def _ip4(s: str) -> int | None:
    """An IPv4 address as an integer; None for IPv6 or an invalid address (as ipv4Int in net.js)."""
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    return int(a) if a.version == 4 else None


def _r3(x: float | None) -> float | None:
    return None if x is None else round(x, 3)


_NETS: dict[tuple[str, ...], NetClassifier] = {}


def _nets_for(cfg: Config) -> NetClassifier:
    """One classifier per internal_nets list (it caches its answers), for classifying sources."""
    key = tuple(cfg.internal_nets)
    nc = _NETS.get(key)
    if nc is None:
        if len(_NETS) >= 8:
            _NETS.clear()
        nc = _NETS[key] = NetClassifier(cfg.internal_nets)
    return nc


def _split(edges) -> dict:
    """Flows, destinations, blocked flows and bytes of a group of edges."""
    snt = sum(e.sent for e in edges)
    rcv = sum(e.rcvd for e in edges)
    return {"flows": sum(e.flows for e in edges), "peers": len({e.dst for e in edges}),
            "blocked": sum(e.blocked for e in edges), "sent": snt, "rcvd": rcv,
            "sent_rcvd_ratio": None if rcv == 0 else round(snt / rcv, 3),
            "zero_rcvd_edges": sum(1 for e in edges if e.sent > 0 and e.rcvd == 0)}


def _seq_share(xs: list[int]) -> float | None:
    """Share of consecutive pairs that step by exactly one; None with fewer than 3 values."""
    if len(xs) < 3:
        return None
    return round(sum(1 for a, b in zip(xs, xs[1:]) if b - a == 1) / (len(xs) - 1), 3)


def build_fingerprint(s: Session, profiles: ProfileStore, cfg: Config,
                      nets: NetClassifier | None = None) -> Fingerprint:
    return fingerprint_agg(aggregate(s, cfg, nets), profiles, cfg)


def fingerprint_agg(agg: SessionAgg, profiles: ProfileStore, cfg: Config) -> Fingerprint:
    edges = agg.edges
    n = agg.flows
    prof = profiles.get(agg.entity)
    has_history = prof is not None and prof.sessions >= cfg.min_history

    # --------------------------------------------------------------- features
    svc_count: dict[str, int] = defaultdict(int)
    svc_bytes: dict[str, int] = defaultdict(int)
    dsts_per_svc: dict[str, set[str]] = defaultdict(set)
    ports_per_dst: dict[str, set[str]] = defaultdict(set)
    flows_per_dst: dict[str, int] = defaultdict(int)
    bytes_per_dst: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    ok_per_dst: dict[str, bool] = defaultdict(bool)
    internal_of: dict[str, bool] = {}
    for e in edges:
        svc_count[e.service] += e.flows
        svc_bytes[e.service] += e.sent + e.rcvd
        dsts_per_svc[e.service].add(e.dst)
        ports_per_dst[e.dst].add(e.service)
        flows_per_dst[e.dst] += e.flows
        bytes_per_dst[e.dst][0] += e.sent
        bytes_per_dst[e.dst][1] += e.rcvd
        ok_per_dst[e.dst] |= e.ok
        internal_of[e.dst] = e.internal
    dsts = set(internal_of)
    internal_dsts = {d for d, i in internal_of.items() if i}
    blocked = sum(e.blocked for e in edges)
    sent = sum(e.sent for e in edges)
    rcvd = sum(e.rcvd for e in edges)
    span = agg.end - agg.start
    mean_delta = span / (n - 1) if n > 1 else 0.0
    top_services = sorted(svc_count.items(), key=lambda kv: (-kv[1], kv[0]))
    burst = agg.burst

    features = {
        "flows": n,
        "flows_after_window": agg.truncated,
        # counted only to the end of a search slice: a lower bound (display and evidence quality only)
        **({"flows_after_window_partial": True} if agg.truncated_open is True else {}),
        "distinct_peers": len(dsts),
        "internal_peers": len(internal_dsts),
        "external_peers": len(dsts) - len(internal_dsts),
        "distinct_services": len(svc_count),
        "blocked_flows": blocked,
        "deny_ratio": round(blocked / n, 3) if n else 0.0,
        "mean_delta_s": round(mean_delta, 3),
        "max_distinct_peers_per_burst": burst,
        "bytes_sent": sent,
        "bytes_rcvd": rcvd,
        "duration_s": round(span, 1),
        "top_services": [list(kv) for kv in top_services[:8]],
        "host_history_sessions": prof.sessions if prof else 0,
    }

    # Rates, fan-out, shares and splits (not tokens: they never change the vector).
    # One record per closed session or blocked attempt, so a rate is not an attempt rate.
    features["record_rate_span_per_min"] = round(60 * n / span, 3) if span > 0 else None
    features["record_rate_window_per_min"] = round(60 * n / cfg.window, 3) if cfg.window > 0 else None
    tcp_per_dst: dict[str, set[str]] = defaultdict(set)
    udp_per_dst: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        p = _proto_of(e.service)
        if p == "tcp":
            tcp_per_dst[e.dst].add(e.service)
        elif p == "udp":
            udp_per_dst[e.dst].add(e.service)
    # the framework's port fan-out: tcp and udp ports only (ICMP and portless protocols have none)
    features["max_tcp_ports_per_dst"] = max((len(v) for v in tcp_per_dst.values()), default=0)
    features["max_udp_ports_per_dst"] = max((len(v) for v in udp_per_dst.values()), default=0)
    features["max_services_per_dst"] = max((len(v) for v in ports_per_dst.values()), default=0)
    features["max_dsts_per_service"] = max((len(v) for k, v in dsts_per_svc.items() if k not in SWEEP_EXEMPT),
                                           default=0)
    features["distinct_pairs"] = len(edges)
    features["top_dst_flow_share"] = round(max(flows_per_dst.values()) / n, 3) if n and edges else None
    features["top_service_flow_share"] = round(top_services[0][1] / n, 3) if n and edges else None
    total_bytes = sent + rcvd
    features["top_dst_byte_share"] = (round(max(a + b for a, b in bytes_per_dst.values()) / total_bytes, 3)
                                      if total_bytes > 0 else None)
    features["top_service_byte_share"] = round(max(svc_bytes.values()) / total_bytes, 3) if total_bytes > 0 else None
    src_internal = _nets_for(cfg).is_internal(agg.entity)
    features["by_direction"] = {
        "east_west": _split([e for e in edges if src_internal and e.internal]),
        "outbound": _split([e for e in edges if src_internal and not e.internal]),
        "inbound": _split([e for e in edges if not src_internal and e.internal]),
        "transit": _split([e for e in edges if not src_internal and not e.internal]),
    }
    features["by_protocol"] = {p: _split([e for e in edges if _proto_of(e.service) == p])
                               for p in ("tcp", "udp", "icmp", "other")}
    features["retry_flows"] = sum(e.flows - 1 for e in edges if e.blocked > 0 and e.flows >= 2)
    features["fully_blocked_edges"] = sum(1 for e in edges if e.blocked == e.flows)
    # timing is only used on edges with enough intervals; the CV is None when the mean interval is 0
    timed = [e for e in edges if e.flows - 1 >= cfg.min_timing_intervals]
    regular = [e for e in timed if e.iv_mean >= 5 and e.iv_cv is not None and e.iv_cv <= cfg.beacon_max_cv]
    features["regular_edges"] = len(regular)
    features["irregular_edges"] = sum(1 for e in timed if e.iv_cv is not None and e.iv_cv >= IRREGULAR_CV)
    features["regular_retry_edges"] = sum(1 for e in regular if e.blocked == e.flows and e.flows >= cfg.retry_min_flows)
    features["edge_timing"] = [
        {"dst": e.dst, "service": e.service, "n": e.flows - 1, "every_s": round(e.iv_mean, 3), "cv": _r3(e.iv_cv)}
        for e in sorted(timed, key=lambda e: (-e.flows, e.dst, e.service))[:5]]
    # First-contact order (edges are ordered by first, dst, service). With whole-second
    # timestamps, order within a tie is by address string: see first_contact_ties.
    order: list[str] = []
    seen: set[str] = set()
    for e in edges:
        if e.dst not in seen:
            seen.add(e.dst)
            order.append(e.dst)
    features["seq_dst_share"] = _seq_share([x for x in map(_ip4, order) if x is not None])
    ports: list[int] = []
    seen_ports: set[int] = set()
    for e in edges:
        if _proto_of(e.service) in ("tcp", "udp"):
            ps = e.service.split("/", 1)[0]
            if ps.isascii() and ps.isdigit() and int(ps) not in seen_ports:
                seen_ports.add(int(ps))
                ports.append(int(ps))
    features["seq_port_share"] = _seq_share(ports)
    features["first_contact_ties"] = sum(1 for a, b in zip(edges, edges[1:]) if a.first == b.first)
    service_order: list[list] = []
    seen = set()
    for e in edges:
        if e.service not in seen and len(service_order) < 10:
            seen.add(e.service)
            service_order.append([e.service, round(e.first - agg.start, 3)])
    features["service_order"] = service_order
    by_net: dict[str, set[str]] = defaultdict(set)
    for d in internal_dsts:
        by_net[subnet_of(d)].add(d)
    coverage = []
    for net, ds in sorted(by_net.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:3]:
        v4 = [x for x in map(_ip4, ds) if x is not None]
        known = profiles.subnet_known_count(net)
        known_targeted = sum(1 for d in ds if profiles.has_peer(d))
        coverage.append({
            "subnet": net, "dsts": len(ds),
            "of_254": round(sum(1 for x in v4 if 1 <= x % 256 <= 254) / 254, 3) if v4 else None,
            "known": known, "known_targeted": known_targeted,
            "of_known": None if known == 0 else round(known_targeted / known, 3),
            "unknown_targeted": len(ds) - known_targeted,
        })
    features["subnet_coverage"] = coverage
    # what was first contacted after the first fully blocked connection (not proof of adaptation)
    fully_blocked = [e for e in edges if e.blocked == e.flows]
    if fully_blocked:
        td = min(e.first for e in fully_blocked)
        before = {e.service for e in edges if e.first <= td}
        after = [e for e in edges if e.first > td and e.service not in before]
        features["after_block"] = {
            "first_block_s": round(td - agg.start, 3),
            "new_services_after": len({e.service for e in after}),
            "first_change_s": None if not after else round(min(e.first for e in after) - td, 3),
        }
    else:
        features["after_block"] = None
    features["max_auth_allowed_flows"] = max((e.flows - e.blocked for e in edges if e.service in AUTH_SERVICES),
                                             default=0)
    # services per internal destination, web/DNS/NTP excluded (broad_discovery)
    broad_svcs: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.internal and e.service not in SWEEP_EXEMPT:
            broad_svcs[e.dst].add(e.service)
    broad = sorted(d for d, sv in broad_svcs.items() if len(sv) >= cfg.broad_services)
    features["broad_hosts_count"] = len(broad)

    signals: list[Signal] = []

    def known_admin(d: str) -> bool:
        """This host has used an admin port to d before."""
        return has_history and any(f"{d}|{sv}" in prof.peer_services for sv in ADMIN_PORTS)

    # ------------------------------------------------------------ NOVELTY
    if not has_history:
        signals.append(Signal("novelty", "new_host", 1,
                              f"Host has little or no history ({features['host_history_sessions']} prior sessions)"))
    else:
        ok_edges = [e for e in edges if e.ok]
        novel_svcs = sorted({e.service for e in ok_edges} - prof.services)
        if novel_svcs:
            sev = 3 if any(sv in ADMIN_PORTS for sv in novel_svcs) else 2
            signals.append(Signal("novelty", "novel_service", sev,
                                  f"Novel services for this host: {_short_list(novel_svcs)}",
                                  novel_svcs, novel_svcs))
        novel_int = sorted({e.dst for e in ok_edges if e.internal} - prof.peers)
        if novel_int:
            signals.append(Signal("novelty", "novel_internal_peer", 2 if len(novel_int) >= 3 else 1,
                                  f"Novel internal peers: {len(novel_int)} ({_short_list(novel_int, 4)})",
                                  novel_int))
        novel_nets = sorted({subnet_of(e.dst) for e in ok_edges if e.internal} - prof.subnets)
        if novel_nets:
            signals.append(Signal("novelty", "novel_internal_subnet", 2,
                                  f"First contact with internal subnets: {_short_list(novel_nets, 4)}",
                                  novel_nets))
    rare_ext = sorted(
        d for d in dsts
        if not internal_of[d]
        and ok_per_dst[d]
        and profiles.peer_popularity(d, exclude=agg.entity) < cfg.rare_peer_max_sources
        and (prof is None or d not in prof.peers)
        # CDNs rotate IPs; only flag never-seen peers with real use.
        and (flows_per_dst[d] >= 3 or sum(bytes_per_dst[d]) > 1_000_000)
    )
    if rare_ext:
        signals.append(Signal("novelty", "rare_external_peer", 2,
                              f"External peers no host in the baseline has used: {_short_list(rare_ext, 4)}",
                              rare_ext))

    # --------------------------------------------------------------- PACE
    if burst >= cfg.burst_distinct:
        signals.append(Signal("pace", "machine_speed_fanout", 3,
                              f"Machine-speed internal fan-out: {burst} distinct internal peers within "
                              f"{cfg.burst_window:.0f}s"))
    beacon_edges = sorted(
        (e for e in edges
         if e.ok  # a blocked edge repeating is a retry (persistent_retry), not a beacon
         and e.flows >= cfg.beacon_min_flows
         and e.iv_mean >= 5  # sub-5s repetition is keep-alive / burst, not beaconing
         and e.iv_cv is not None and e.iv_cv <= cfg.beacon_max_cv
         and not (prof is not None and e.dst in prof.peers)),  # known periodic peers (AV, NTP) are fine
        key=lambda e: (e.dst, e.service))
    if beacon_edges:
        beacons = [f"{e.dst} {e.service} every {e.iv_mean:.0f}s (cv {e.iv_cv:.2f} over {e.flows - 1} intervals)"
                   for e in beacon_edges]
        signals.append(Signal("pace", "periodic_beacon", 3,
                              f"Metronomic periodic connections: {_short_list(beacons, 3)}", beacons,
                              sorted({e.service for e in beacon_edges})))
    retry_edges = sorted((e for e in edges if e.blocked == e.flows and e.flows >= cfg.retry_min_flows),
                         key=lambda e: (e.dst, e.service))
    if retry_edges:
        retries = [f"{e.dst} {e.service}: {e.flows} blocked attempts every {e.iv_mean:.0f}s "
                   f"(cv {e.iv_cv:.2f} over {e.flows - 1} intervals)" if e.iv_cv is not None
                   else f"{e.dst} {e.service}: {e.flows} blocked attempts" for e in retry_edges]
        signals.append(Signal("pace", "persistent_retry", 1,
                              f"Repeated blocked attempts: {_short_list(retries, 3)}", retries,
                              sorted({e.service for e in retry_edges})))

    # ---------------------------------------------------------- STRUCTURE
    sweeps = sorted(((len(v), k) for k, v in dsts_per_svc.items()
                     if len(v) >= cfg.sweep_hosts and k not in SWEEP_EXEMPT), reverse=True)
    if sweeps:
        signals.append(Signal("structure", "horizontal_sweep", 3,
                              "Horizontal sweep: " + ", ".join(f"{c} hosts on {k}" for c, k in sweeps[:3]),
                              [k for _, k in sweeps], [k for _, k in sweeps]))
    vscans = sorted(((len(v), k) for k, v in ports_per_dst.items() if len(v) >= cfg.vscan_ports), reverse=True)
    if vscans:
        # every service on the destination, ICMP and portless ones included (see max_tcp_ports_per_dst)
        signals.append(Signal("structure", "vertical_scan", 3,
                              "Vertical scan: " + ", ".join(f"{c} services (port/protocol) on {k}" for c, k in vscans[:3]),
                              [k for _, k in vscans]))
    swept = {k for _, k in sweeps}
    vscanned = {k for _, k in vscans}
    broad_set: set[str] = set()
    if not sweeps and not vscans and len(broad) >= cfg.broad_hosts:
        broad_set = set(broad)
        svcs = sorted(set().union(*(broad_svcs[d] for d in broad)))
        pairs = sum(len(broad_svcs[d]) for d in broad)
        signals.append(Signal("structure", "broad_discovery", 3,
                              f"Broad discovery: {len(broad)} internal hosts each contacted on {cfg.broad_services} "
                              f"or more services ({pairs} host/service pairs, {len(svcs)} services)",
                              svcs, svcs))

    def scan_edge(e) -> bool:
        return e.service in swept or e.dst in vscanned or e.dst in broad_set

    # permitted admin-port use; a scan's single permitted probe of a destination is not counted
    lateral: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.service in ADMIN_PORTS and e.internal and e.ok and (not scan_edge(e) or e.flows - e.blocked >= 2):
            lateral[e.service].add(e.dst)
    lateral_hosts = {d for d in (set().union(*lateral.values()) if lateral else set()) if not known_admin(d)}
    if len(lateral_hosts) >= cfg.lateral_hosts:
        used = sorted(sv for sv, ds in lateral.items() if ds & lateral_hosts)
        names = sorted({ADMIN_PORTS[sv] for sv in used})
        signals.append(Signal("structure", "lateral_admin_fanout", 3,
                              f"Permitted admin-port fan-out ({'/'.join(names)} ports) to {len(lateral_hosts)} internal hosts",
                              names, used))
    # blocked admin-port attempts that no scan signal and no permitted admin use explains
    ok_admin = {e.dst for e in edges if e.service in ADMIN_PORTS and e.internal and e.ok}
    blocked_admin_edges = [e for e in edges
                           if e.service in ADMIN_PORTS and e.internal and not e.ok and e.service not in swept
                           and e.dst not in vscanned and e.dst not in broad_set and e.dst not in ok_admin]
    blocked_admin: dict[str, set[str]] = defaultdict(set)
    for e in blocked_admin_edges:
        blocked_admin[e.service].add(e.dst)
    blocked_admin_hosts = {d for d in (set().union(*blocked_admin.values()) if blocked_admin else set())
                           if not known_admin(d)}
    blocked_admin_fired = len(blocked_admin_hosts) >= cfg.lateral_hosts
    if blocked_admin_fired:
        used = sorted(sv for sv, ds in blocked_admin.items() if ds & blocked_admin_hosts)
        names = sorted({ADMIN_PORTS[sv] for sv in used})
        signals.append(Signal("structure", "blocked_admin_fanout", 1,
                              f"Blocked admin-port attempts ({'/'.join(names)} ports) to {len(blocked_admin_hosts)} internal hosts",
                              names, used))
    if has_history:
        auth = sorted((e for e in edges
                       if e.service in AUTH_SERVICES and e.flows - e.blocked >= cfg.auth_repeat_flows
                       and f"{e.dst}|{e.service}" not in prof.peer_services),
                      key=lambda e: (-(e.flows - e.blocked), e.dst, e.service))
        if auth:
            items = [f"{e.dst} {e.service} x{e.flows - e.blocked}" for e in auth]
            signals.append(Signal("structure", "auth_service_repeat", 2,
                                  f"Repeated permitted connections to authentication ports: {_short_list(items, 3)}",
                                  items, sorted({e.service for e in auth})))
    # the blocked ratio of what the signals above do not already explain (no stacking)
    explained = {(e.dst, e.service) for e in edges
                 if e.service in swept or e.dst in vscanned
                 or (e.internal and e.service not in SWEEP_EXEMPT and e.dst in broad_set)}
    if blocked_admin_fired:
        explained |= {(e.dst, e.service) for e in blocked_admin_edges if e.dst in blocked_admin_hosts}
    explained |= {(e.dst, e.service) for e in retry_edges}
    rn = n - sum(e.flows for e in edges if (e.dst, e.service) in explained)
    rb = blocked - sum(e.blocked for e in edges if (e.dst, e.service) in explained)
    if rn >= 10 and rb / rn >= cfg.deny_ratio:
        lead = ("High blocked-connection ratio on edges not explained by other signals" if explained
                else "High blocked-connection ratio")
        signals.append(Signal("structure", "high_deny_ratio", 2, f"{lead}: {rb}/{rn} ({100 * rb / rn:.0f}%)"))
    uploads, upload_dsts = [], []
    for d in sorted(dsts):
        snt, rcv = bytes_per_dst[d]
        if not internal_of[d] and snt >= cfg.upload_bytes and snt >= cfg.upload_ratio * max(rcv, 1):
            uploads.append(f"{_fmt_bytes(snt)} to {d}" + (" (nothing received)" if rcv == 0 else ""))
            upload_dsts.append(d)
    if uploads:
        signals.append(Signal("structure", "large_upload", 3,
                              f"Lopsided outbound transfer: {_short_list(uploads, 3)}", uploads))

    # admin ports new to this host with permitted use beyond a scan's single probe
    features["novel_admin_services"] = sorted(
        {e.service for e in edges
         if e.ok and e.service in ADMIN_PORTS and e.service not in prof.services
         and (not scan_edge(e) or e.flows - e.blocked >= 2)}) if has_history else []
    features["external_beacon_dsts"] = sorted({e.dst for e in beacon_edges if not e.internal})
    # the large_upload rule's external destinations (sorted): set only when there are any, so every other session's
    # features stay as they were. A features key, not a token: vectors do not change.
    if upload_dsts:
        features["upload_dsts"] = upload_dsts

    signals.sort(key=lambda x: -x.severity)  # stable: ties keep pillar order

    # ------------------------------------------------------------ text
    when = datetime.fromtimestamp(agg.start, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    key = " | ".join(sig.text for sig in signals if sig.kind != "new_host") or "None"
    svc_txt = ", ".join(f"{k} x{v}" for k, v in top_services[:8])
    summary = (
        f"Host {agg.entity} active from {when} for {span:.0f}s. "
        f"{n} flows to {len(dsts)} peers ({len(internal_dsts)} internal, {features['external_peers']} external), "
        f"{len(svc_count)} services: {svc_txt}. "
        f"Blocked {blocked}. Mean gap {mean_delta:.2f}s. "
        f"Sent {_fmt_bytes(sent)}, received {_fmt_bytes(rcvd)}."
    )
    text = f"Key Signals: {key}. Session Summary: {summary}"

    # ---------------------------------------------------------- tokens
    # Weighted bag of generalised tokens. Signal tokens dominate - this is the
    # token-space equivalent of PLoB's "front-loading".
    tokens: dict[str, float] = defaultdict(float)
    for sig in signals:
        w = SEVERITY_WEIGHT[sig.severity]
        tokens[f"sig:{sig.kind}"] += w
        tokens[f"pillar:{sig.pillar}"] += w / 2
        for tag in sig.tags[:10]:
            tokens[f"sig:{sig.kind}:{tag}"] += w / 2
    for svc, c in top_services:
        side = "int" if any(internal_of[d] for d in dsts_per_svc[svc]) else "ext"
        tokens[f"svc:{svc}"] += 1 + math.log1p(c)
        tokens[f"svc:{svc}:{side}"] += 0.5 + 0.5 * math.log1p(len(dsts_per_svc[svc]))
    for d in sorted(dsts):
        tokens[f"peer:{d}"] += 0.15
    tokens[f"b:flows:{_bucket(n)}"] += 1
    tokens[f"b:peers:{_bucket(len(dsts))}"] += 1
    tokens[f"b:intpeers:{_bucket(len(internal_dsts))}"] += 1
    tokens[f"b:deny:{_bucket(blocked)}"] += 1
    tokens[f"b:burst:{_bucket(burst)}"] += 1
    tokens[f"b:sent:{_bucket(sent / 1e5)}"] += 0.5

    return Fingerprint(
        session_id=agg.session_id, entity=agg.entity, start=agg.start, end=agg.end,
        features=features, signals=signals, text=text, tokens=dict(tokens),
    )
