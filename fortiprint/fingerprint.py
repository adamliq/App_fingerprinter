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
"""
from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .baseline import ProfileStore
from .config import ADMIN_PORTS, Config, NetClassifier, subnet_of
from .sessionize import Session


@dataclass
class Signal:
    pillar: str     # novelty | pace | structure
    kind: str       # machine-readable, e.g. horizontal_sweep
    severity: int   # 1 (weak) .. 3 (strong)
    text: str       # human-readable, goes into the fingerprint
    details: list[str] = field(default_factory=list)  # e.g. services or peers involved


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
        d = asdict(self)
        return d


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


def _max_distinct_in_window(times_dsts: list[tuple[float, str]], window: float) -> int:
    best, lo = 0, 0
    counts: Counter[str] = Counter()
    for hi, (t, d) in enumerate(times_dsts):
        counts[d] += 1
        while t - times_dsts[lo][0] > window:
            od = times_dsts[lo][1]
            counts[od] -= 1
            if counts[od] == 0:
                del counts[od]
            lo += 1
        best = max(best, len(counts))
    return best


def _short_list(items, n=5) -> str:
    items = list(items)
    s = ", ".join(items[:n])
    return s + (f" (+{len(items) - n} more)" if len(items) > n else "")


def build_fingerprint(s: Session, profiles: ProfileStore, cfg: Config,
                      nets: NetClassifier | None = None) -> Fingerprint:
    nets = nets or NetClassifier(cfg.internal_nets)
    flows = s.flows
    n = len(flows)
    prof = profiles.get(s.entity)
    has_history = prof is not None and prof.sessions >= cfg.min_history

    # --------------------------------------------------------------- features
    svc_count: Counter[str] = Counter(f.service for f in flows)
    dsts = {f.dstip for f in flows}
    internal_dsts = {d for d in dsts if nets.is_internal(d)}
    blocked = sum(f.blocked for f in flows)
    times = [f.ts for f in flows]
    deltas = [b - a for a, b in zip(times, times[1:])]
    mean_delta = statistics.fmean(deltas) if deltas else 0.0
    sent = sum(f.sentbyte for f in flows)
    rcvd = sum(f.rcvdbyte for f in flows)

    dsts_per_svc: dict[str, set[str]] = defaultdict(set)
    ports_per_dst: dict[str, set[str]] = defaultdict(set)
    flows_per_dst: dict[str, list[float]] = defaultdict(list)
    bytes_per_dst: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for f in flows:
        dsts_per_svc[f.service].add(f.dstip)
        ports_per_dst[f.dstip].add(f.service)
        flows_per_dst[f.dstip].append(f.ts)
        bytes_per_dst[f.dstip][0] += f.sentbyte
        bytes_per_dst[f.dstip][1] += f.rcvdbyte

    # Browsers legitimately hit dozens of CDN IPs per second; internal fan-out
    # at that speed is what scanners and worms do.
    burst = _max_distinct_in_window([(f.ts, f.dstip) for f in flows if f.dstip in internal_dsts],
                                    cfg.burst_window)

    features = {
        "flows": n,
        "flows_after_window": s.truncated_flows,
        "distinct_peers": len(dsts),
        "internal_peers": len(internal_dsts),
        "external_peers": len(dsts) - len(internal_dsts),
        "distinct_services": len(svc_count),
        "blocked_flows": blocked,
        "deny_ratio": round(blocked / n, 3),
        "mean_delta_s": round(mean_delta, 3),
        "max_distinct_peers_per_burst": burst,
        "bytes_sent": sent,
        "bytes_rcvd": rcvd,
        "duration_s": round(s.end - s.start, 1),
        "top_services": svc_count.most_common(8),
        "host_history_sessions": prof.sessions if prof else 0,
    }

    signals: list[Signal] = []

    # ------------------------------------------------------------ NOVELTY
    if not has_history:
        signals.append(Signal("novelty", "new_host", 1,
                              f"Host has little or no history ({features['host_history_sessions']} prior sessions)"))
    else:
        ok_flows = [f for f in flows if not f.blocked]
        novel_svcs = sorted({f.service for f in ok_flows} - prof.services)
        if novel_svcs:
            sev = 3 if any(sv in ADMIN_PORTS for sv in novel_svcs) else 2
            signals.append(Signal("novelty", "novel_service", sev,
                                  f"Novel services for this host: {_short_list(novel_svcs)}", novel_svcs))
        novel_int = sorted({f.dstip for f in ok_flows if nets.is_internal(f.dstip)} - prof.peers)
        if novel_int:
            signals.append(Signal("novelty", "novel_internal_peer", 2 if len(novel_int) >= 3 else 1,
                                  f"Novel internal peers: {len(novel_int)} ({_short_list(novel_int, 4)})",
                                  novel_int))
        novel_nets = sorted({subnet_of(f.dstip) for f in ok_flows if nets.is_internal(f.dstip)} - prof.subnets)
        if novel_nets:
            signals.append(Signal("novelty", "novel_internal_subnet", 2,
                                  f"First contact with internal subnets: {_short_list(novel_nets, 4)}",
                                  novel_nets))
    rare_ext = sorted(
        d for d in dsts
        if not nets.is_internal(d)
        and any(not f.blocked for f in flows if f.dstip == d)
        and profiles.peer_popularity(d, exclude=s.entity) < cfg.rare_peer_max_sources
        and (prof is None or d not in prof.peers)
    )
    # Some never-seen external destinations are normal (CDNs rotate). Flag only
    # if they carry real volume or repeated connections.
    rare_ext = [d for d in rare_ext
                if len(flows_per_dst[d]) >= 3 or sum(bytes_per_dst[d]) > 1_000_000]
    if rare_ext:
        signals.append(Signal("novelty", "rare_external_peer", 2,
                              f"External peers no host in the baseline has used: {_short_list(rare_ext, 4)}",
                              rare_ext))

    # --------------------------------------------------------------- PACE
    if burst >= cfg.burst_distinct:
        signals.append(Signal("pace", "machine_speed_fanout", 3,
                              f"Machine-speed internal fan-out: {burst} distinct internal peers within {cfg.burst_window:.0f}s"))
    beacons = []
    for d, ts in flows_per_dst.items():
        if len(ts) < cfg.beacon_min_flows:
            continue
        iv = [b - a for a, b in zip(ts, ts[1:])]
        m = statistics.fmean(iv)
        if m < 5:  # sub-5s repetition is keep-alive / burst, not beaconing
            continue
        if prof is not None and d in prof.peers:
            continue  # known periodic peer (AV, telemetry, NTP) - novelty-gated
        cv = statistics.pstdev(iv) / m if m else 1.0
        if cv <= cfg.beacon_max_cv:
            beacons.append(f"{d} every {m:.0f}s (cv {cv:.2f})")
    if beacons:
        signals.append(Signal("pace", "periodic_beacon", 3,
                              f"Metronomic periodic connections: {_short_list(beacons, 3)}", beacons))

    # ---------------------------------------------------------- STRUCTURE
    sweeps = sorted(((len(v), k) for k, v in dsts_per_svc.items()
                     if len(v) >= cfg.sweep_hosts and k not in ("53/udp", "443/tcp", "80/tcp", "123/udp")),
                    reverse=True)
    if sweeps:
        signals.append(Signal("structure", "horizontal_sweep", 3,
                              "Horizontal sweep: " + ", ".join(f"{c} hosts on {k}" for c, k in sweeps[:3]),
                              [k for _, k in sweeps]))
    vscans = sorted(((len(v), k) for k, v in ports_per_dst.items() if len(v) >= cfg.vscan_ports), reverse=True)
    if vscans:
        signals.append(Signal("structure", "vertical_scan", 3,
                              "Vertical port scan: " + ", ".join(f"{c} services on {k}" for c, k in vscans[:3]),
                              [k for _, k in vscans]))
    lateral: dict[str, set[str]] = defaultdict(set)
    for f in flows:
        if f.service in ADMIN_PORTS and nets.is_internal(f.dstip):
            lateral[f.service].add(f.dstip)
    lateral_hosts = set().union(*lateral.values()) if lateral else set()
    if has_history:
        # Only count admin-protocol peers this host has not used before.
        lateral_hosts = {d for d in lateral_hosts
                         if not any(f"{d}|{sv}" in prof.peer_services for sv in ADMIN_PORTS)}
    if len(lateral_hosts) >= cfg.lateral_hosts:
        names = sorted({ADMIN_PORTS[sv] for sv, ds in lateral.items() if ds & lateral_hosts})
        signals.append(Signal("structure", "lateral_admin_fanout", 3,
                              f"Lateral admin-protocol fan-out ({'/'.join(names)}) to {len(lateral_hosts)} internal hosts",
                              names))
    if n >= 10 and blocked / n >= cfg.deny_ratio:
        signals.append(Signal("structure", "high_deny_ratio", 2,
                              f"High blocked-connection ratio: {blocked}/{n} ({100 * blocked / n:.0f}%)"))
    uploads = []
    for d, (snt, rcv) in bytes_per_dst.items():
        if not nets.is_internal(d) and snt >= cfg.upload_bytes and snt >= cfg.upload_ratio * max(rcv, 1):
            uploads.append(f"{_fmt_bytes(snt)} to {d}")
    if uploads:
        signals.append(Signal("structure", "large_upload", 3,
                              f"Lopsided outbound transfer: {_short_list(uploads, 3)}", uploads))

    signals.sort(key=lambda x: -x.severity)

    # ------------------------------------------------------------ text
    when = datetime.fromtimestamp(s.start, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    key = " | ".join(sig.text for sig in signals if sig.kind != "new_host") or "None"
    svc_txt = ", ".join(f"{k} x{v}" for k, v in svc_count.most_common(8))
    summary = (
        f"Host {s.entity} active from {when} for {features['duration_s']:.0f}s. "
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
        w = {1: 2.0, 2: 4.0, 3: 6.0}[sig.severity]
        tokens[f"sig:{sig.kind}"] += w
        tokens[f"pillar:{sig.pillar}"] += w / 2
        for det in sig.details[:10]:
            if "/" in det and det.split("/")[0].isdigit():  # service-like detail
                tokens[f"sig:{sig.kind}:{det}"] += w / 2
    for svc, c in svc_count.items():
        side = "int" if any(nets.is_internal(d) for d in dsts_per_svc[svc]) else "ext"
        tokens[f"svc:{svc}"] += 1 + math.log1p(c)
        tokens[f"svc:{svc}:{side}"] += 0.5 + 0.5 * math.log1p(len(dsts_per_svc[svc]))
    for d in dsts:
        tokens[f"peer:{d}"] += 0.15
    tokens[f"b:flows:{_bucket(n)}"] += 1
    tokens[f"b:peers:{_bucket(len(dsts))}"] += 1
    tokens[f"b:intpeers:{_bucket(len(internal_dsts))}"] += 1
    tokens[f"b:deny:{_bucket(blocked)}"] += 1
    tokens[f"b:burst:{_bucket(burst)}"] += 1
    tokens[f"b:sent:{_bucket(sent / 1e5)}"] += 0.5

    return Fingerprint(
        session_id=s.session_id, entity=s.entity, start=s.start, end=s.end,
        features=features, signals=signals, text=text, tokens=dict(tokens),
    )
