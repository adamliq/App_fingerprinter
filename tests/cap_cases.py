"""Synthetic sessions around the 24-hour session cap, for the cap-boundary threshold tests (as capAggs in
splunk_app/test/_demo.mjs): always-on source IPs with a session just after 00:00 UTC each day, which resemble each
other less, and one at 09:00 UTC on a few of their own peers."""
from datetime import datetime, timezone

from fortiprint.aggregate import Edge, SessionAgg

DAY0 = 1796083200.0  # 2026-12-01T00:00:00Z, a multiple of every session cap


def _stamp(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def agg_at(entity: str, start: float, peers: list[tuple[str, str]]) -> SessionAgg:
    """One session of `entity` from `start`: 6 permitted flows to each (dst, service) peer."""
    edges = [Edge(dst, service, dst.startswith("10."), 6, 0, 900 + 10 * i, 2400, start + i, start + 250 + i, 50.0, 0.3)
             for i, (dst, service) in enumerate(peers)]
    return SessionAgg(f"{entity}@{_stamp(start)}", entity, start, start + 250 + len(peers) - 1, 6 * len(peers), 0, 1, edges)


def cap_aggs(servers: int = 60, days: int = 2, at: float = 30, day0: float = DAY0) -> list[SessionAgg]:
    """Per day and source IP (10.30.0.x): a session `at` seconds after 00:00 UTC on a day-dependent mix of peers, and
    one at 09:00 UTC on 2-3 of its own peers."""
    out = []
    for d in range(days):
        for s in range(servers):
            e, t0 = f"10.30.0.{s + 1}", day0 + d * 86400
            own = [(f"10.40.{s}.1", "445/tcp"), (f"10.40.{s}.2", "389/tcp"), (f"10.40.{s}.3", "88/tcp")]
            out.append(agg_at(e, t0 + at, [own[d % 3], (f"10.41.{(s + d) % 7}.9", f"{1433 + (s * 3 + d) % 5}/tcp"),
                                           (f"52.1.{(s * d) % 11}.7", "443/tcp")]))
            out.append(agg_at(e, t0 + 9 * 3600 + s, own[:2 + s % 2]))
    return sorted(out, key=lambda a: (a.start, a.entity))
