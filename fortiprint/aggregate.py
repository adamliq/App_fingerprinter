"""Session -> edge aggregates: the portable intermediate representation.

A session is reduced to one row per (destination, service) "edge" plus two
session-level numbers. Everything the fingerprint needs can be computed from
this, which has two benefits:

* SPL can produce exactly these rows with ``stats``/``streamstats``, so a
  browser client never has to download raw flows (see ``splunk_app/``);
* the JavaScript engine in the Splunk app consumes the same JSON, so Python
  and browser fingerprints/vectors are identical (tested in CI).
"""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field

from .config import Config, NetClassifier
from .sessionize import Session
from .version import FORMAT_VERSION

# Every session aggregate carries "v": the fingerprint format it was cut and aggregated with
# (aggregates without it, or with 1, are from 0.3.0 or older).
SCHEMA_VERSION = FORMAT_VERSION


@dataclass
class Edge:
    dst: str
    service: str            # "445/tcp", "53/udp", "icmp"
    internal: bool
    flows: int = 0
    blocked: int = 0
    sent: int = 0
    rcvd: int = 0
    first: float = 0.0      # epoch seconds
    last: float = 0.0
    iv_mean: float = 0.0    # mean inter-arrival time between this edge's flows
    iv_cv: float | None = None  # coefficient of variation of those intervals

    @property
    def ok(self) -> bool:
        """At least one flow on this edge was allowed by the firewall."""
        return self.flows > self.blocked


@dataclass
class SessionAgg:
    session_id: str
    entity: str
    start: float
    end: float
    flows: int
    truncated: int
    burst: int              # max distinct internal peers within cfg.burst_window seconds
    edges: list[Edge] = field(default_factory=list)
    # truncated is a lower bound: counted only to the end of a time-sliced Splunk search, and the
    # session may go on past it (set by the Splunk app; written only when true)
    truncated_open: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        if not self.truncated_open:
            del d["truncated_open"]
        d["v"] = SCHEMA_VERSION
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "SessionAgg":
        # counts read as the browser reads them: JSON.parse makes 250.0 the integer 250, so "250 flows" in both
        edges = [Edge(**{k: _count(v) if k in _EDGE_COUNTS else v for k, v in e.items()}) for e in d["edges"]]
        return cls(d["session_id"], d["entity"], d["start"], d["end"], _count(d["flows"]),
                   _count(d.get("truncated", 0)), _count(d.get("burst", 0)), edges, d.get("truncated_open") is True)


# The edge fields that count flows or bytes (whole numbers); the others are times and may have fractions.
_EDGE_COUNTS = ("flows", "blocked", "sent", "rcvd")


def _count(v):
    """A count from a file: a float with an integral value as that integer (a hand-made or converted file may write
    250.0), so the texts say 250 flows, as in the browser, where JSON.parse has only one kind of number."""
    return int(v) if isinstance(v, float) and v.is_integer() else v


def max_distinct_in_window(times_dsts: list[tuple[float, str]], window: float) -> int:
    """Sliding window: the largest number of distinct dsts seen within `window` seconds."""
    best, lo = 0, 0
    counts: Counter[str] = Counter()
    for t, d in times_dsts:
        counts[d] += 1
        while t - times_dsts[lo][0] > window:
            od = times_dsts[lo][1]
            counts[od] -= 1
            if counts[od] == 0:
                del counts[od]
            lo += 1
        best = max(best, len(counts))
    return best


def aggregate(s: Session, cfg: Config, nets: NetClassifier | None = None) -> SessionAgg:
    nets = nets or NetClassifier(cfg.internal_nets)
    edges: dict[tuple[str, str], Edge] = {}
    times: dict[tuple[str, str], list[float]] = defaultdict(list)
    for f in s.flows:
        k = (f.dstip, f.service)
        e = edges.get(k)
        if e is None:
            e = edges[k] = Edge(f.dstip, f.service, nets.is_internal(f.dstip), first=f.ts, last=f.ts)
        e.flows += 1
        e.blocked += f.blocked
        e.sent += f.sentbyte
        e.rcvd += f.rcvdbyte
        e.first = min(e.first, f.ts)
        e.last = max(e.last, f.ts)
        times[k].append(f.ts)
    for k, e in edges.items():
        ts = times[k]
        if len(ts) >= 2:
            iv = [b - a for a, b in zip(ts, ts[1:])]
            e.iv_mean = statistics.fmean(iv)
            e.iv_cv = statistics.pstdev(iv) / e.iv_mean if e.iv_mean > 0 else None
    burst = max_distinct_in_window(
        [(f.ts, f.dstip) for f in s.flows if nets.is_internal(f.dstip)], cfg.burst_window)
    ordered = sorted(edges.values(), key=lambda e: (e.first, e.dst, e.service))
    return SessionAgg(s.session_id, s.entity, s.start, s.end, len(s.flows), s.truncated_flows,
                      burst, ordered)
