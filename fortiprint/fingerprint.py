"""Signal-amplified session fingerprints.

The lesson from PLoB: a plain summary of activity makes a malicious session
look like any other session that uses the same common services. So we first
compute *Key Signals* along three pillars and put them at the front of the
fingerprint (and give them heavy weight in the token vector):

* Novelty   - peers / services / subnets this host has never used; destinations
              no other host in the estate has ever contacted.
* Pace      - machine-speed fan-out bursts; metronomic (beacon-like) timing.
* Structure - horizontal sweeps, vertical scans, lateral admin-protocol
              fan-out, high deny ratios, lopsided uploads.

Fingerprints are computed from ``SessionAgg`` edge aggregates only, and every
ordering is explicit, so the JavaScript port in ``splunk_app/`` produces the
same text, tokens and vectors (see tests/test_js_parity.py).
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .aggregate import SessionAgg, aggregate
from .baseline import ProfileStore
from .config import ADMIN_PORTS, Config, NetClassifier, subnet_of
from .sessionize import Session

# Services where many distinct peers are normal (web, DNS, NTP).
SWEEP_EXEMPT = ("53/udp", "443/tcp", "80/tcp", "123/udp")
SEVERITY_WEIGHT = {1: 2.0, 2: 4.0, 3: 6.0}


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
    dsts_per_svc: dict[str, set[str]] = defaultdict(set)
    ports_per_dst: dict[str, set[str]] = defaultdict(set)
    flows_per_dst: dict[str, int] = defaultdict(int)
    bytes_per_dst: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    ok_per_dst: dict[str, bool] = defaultdict(bool)
    internal_of: dict[str, bool] = {}
    for e in edges:
        svc_count[e.service] += e.flows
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
    mean_delta = (agg.end - agg.start) / (n - 1) if n > 1 else 0.0
    top_services = sorted(svc_count.items(), key=lambda kv: (-kv[1], kv[0]))
    burst = agg.burst

    features = {
        "flows": n,
        "flows_after_window": agg.truncated,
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
        "duration_s": round(agg.end - agg.start, 1),
        "top_services": [list(kv) for kv in top_services[:8]],
        "host_history_sessions": prof.sessions if prof else 0,
    }

    signals: list[Signal] = []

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
         if e.flows >= cfg.beacon_min_flows
         and e.iv_mean >= 5  # sub-5s repetition is keep-alive / burst, not beaconing
         and e.iv_cv is not None and e.iv_cv <= cfg.beacon_max_cv
         and not (prof is not None and e.dst in prof.peers)),  # known periodic peers (AV, NTP) are fine
        key=lambda e: (e.dst, e.service))
    if beacon_edges:
        beacons = [f"{e.dst} {e.service} every {e.iv_mean:.0f}s (cv {e.iv_cv:.2f})" for e in beacon_edges]
        signals.append(Signal("pace", "periodic_beacon", 3,
                              f"Metronomic periodic connections: {_short_list(beacons, 3)}", beacons,
                              sorted({e.service for e in beacon_edges})))

    # ---------------------------------------------------------- STRUCTURE
    sweeps = sorted(((len(v), k) for k, v in dsts_per_svc.items()
                     if len(v) >= cfg.sweep_hosts and k not in SWEEP_EXEMPT), reverse=True)
    if sweeps:
        signals.append(Signal("structure", "horizontal_sweep", 3,
                              "Horizontal sweep: " + ", ".join(f"{c} hosts on {k}" for c, k in sweeps[:3]),
                              [k for _, k in sweeps], [k for _, k in sweeps]))
    vscans = sorted(((len(v), k) for k, v in ports_per_dst.items() if len(v) >= cfg.vscan_ports), reverse=True)
    if vscans:
        signals.append(Signal("structure", "vertical_scan", 3,
                              "Vertical port scan: " + ", ".join(f"{c} services on {k}" for c, k in vscans[:3]),
                              [k for _, k in vscans]))
    lateral: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.service in ADMIN_PORTS and e.internal:
            lateral[e.service].add(e.dst)
    lateral_hosts = set().union(*lateral.values()) if lateral else set()
    if has_history:
        # Only count admin-protocol peers this host has not used before.
        lateral_hosts = {d for d in lateral_hosts
                         if not any(f"{d}|{sv}" in prof.peer_services for sv in ADMIN_PORTS)}
    if len(lateral_hosts) >= cfg.lateral_hosts:
        used = sorted(sv for sv, ds in lateral.items() if ds & lateral_hosts)
        names = sorted({ADMIN_PORTS[sv] for sv in used})
        signals.append(Signal("structure", "lateral_admin_fanout", 3,
                              f"Lateral admin-protocol fan-out ({'/'.join(names)}) to {len(lateral_hosts)} internal hosts",
                              names, used))
    if n >= 10 and blocked / n >= cfg.deny_ratio:
        signals.append(Signal("structure", "high_deny_ratio", 2,
                              f"High blocked-connection ratio: {blocked}/{n} ({100 * blocked / n:.0f}%)"))
    uploads = []
    for d in sorted(dsts):
        snt, rcv = bytes_per_dst[d]
        if not internal_of[d] and snt >= cfg.upload_bytes and snt >= cfg.upload_ratio * max(rcv, 1):
            uploads.append(f"{_fmt_bytes(snt)} to {d}")
    if uploads:
        signals.append(Signal("structure", "large_upload", 3,
                              f"Lopsided outbound transfer: {_short_list(uploads, 3)}", uploads))

    signals.sort(key=lambda x: -x.severity)  # stable: ties keep pillar order

    # ------------------------------------------------------------ text
    when = datetime.fromtimestamp(agg.start, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    key = " | ".join(sig.text for sig in signals if sig.kind != "new_host") or "None"
    svc_txt = ", ".join(f"{k} x{v}" for k, v in top_services[:8])
    summary = (
        f"Host {agg.entity} active from {when} for {agg.end - agg.start:.0f}s. "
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
