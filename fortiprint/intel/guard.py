"""The range guard (spec 3.6; the same integer tests as splunk_app/src/engine/intel.js guardRanges).

Over the typed and lookup ranges (the built-in list has none), with wt = window_total = the number of global canonical
addresses of the run (A, spec 3.5.2):
1. per_max = max(256, wt // 100); a range that holds more than per_max addresses of A is dropped;
2. only = the addresses of A held by kept ranges and by no exact entry; when |only| > wt * 5 // 100 and |only| >= 500,
   every kept range is dropped too (the top 5 by count are recorded);
3. the 16 largest drops by (-count, entry) are kept for display.
Exact entries are always kept.
"""
from __future__ import annotations

from .match import Matcher

PER_MIN = 256
SHOWN = 16
ALL_TOP = 5


def guard_ranges(ranges: list[dict], addresses, exact_addresses) -> dict:
    """{window_total, per_max, range_effect {only, limit, dropped_all}, total_dropped, dropped [[entry, m]], kept [range
    entries]} for the range entries `ranges`, the run's global canonical addresses and the set of addresses an exact
    entry lists."""
    a_set = set(addresses)
    wt = len(a_set)
    per_max = max(PER_MIN, wt // 100)
    m = Matcher(ranges)
    count = [0] * len(ranges)
    for a in a_set:
        for i in m.refs(a):
            count[i] += 1
    drops = [(ranges[i]["entry"], count[i]) for i in range(len(ranges)) if count[i] > per_max]
    kept = [i for i in range(len(ranges)) if count[i] <= per_max]
    keep = set(kept)
    exact = set(exact_addresses)
    only = sum(1 for a in a_set if a not in exact and any(i in keep for i in m.refs(a)))
    limit = wt * 5 // 100
    dropped_all = only > limit and only >= 500
    total = len(drops)
    if dropped_all:
        top = sorted(((ranges[i]["entry"], count[i]) for i in kept), key=lambda x: (-x[1], x[0]))[:ALL_TOP]
        drops += top
        total += len(kept)
        kept = []
    shown = sorted(drops, key=lambda x: (-x[1], x[0]))[:SHOWN]
    return {"window_total": wt, "per_max": per_max,
            "range_effect": {"only": only, "limit": limit, "dropped_all": dropped_all},
            "total_dropped": total, "dropped": [[e, n] for e, n in shown], "kept": [ranges[i] for i in kept]}
