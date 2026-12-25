"""Turn a flat flow stream into per-source-IP activity sessions.

FortiGate traffic logs have no logon event, so the "logon" is inferred: a
session starts when a source IP becomes active after `idle_gap` seconds of
silence, and, with `session_cap`, at the first flow after each multiple of
`session_cap` seconds of UTC time that is at least `window` seconds into the
activity, so a source IP that never goes quiet still gets one fingerprinted
window per cap. Like PLoB we then focus on the critical first `window` seconds.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

from .config import Config, NetClassifier
from .parser import Flow


@dataclass
class Session:
    entity: str            # source IP
    start: float
    flows: list[Flow] = field(default_factory=list)
    truncated_flows: int = 0  # flows after the analysis window (counted, not analysed)

    @property
    def end(self) -> float:
        return self.flows[-1].ts if self.flows else self.start

    @property
    def session_id(self) -> str:
        t = datetime.fromtimestamp(self.start, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"{self.entity}@{t}"


def sessionize(flows: Iterable[Flow], cfg: Config) -> list[Session]:
    nets = NetClassifier(cfg.internal_nets)
    by_src: dict[str, list[Flow]] = defaultdict(list)
    for f in flows:
        if cfg.sources == "internal" and not nets.is_internal(f.srcip):
            continue
        by_src[f.srcip].append(f)

    sessions: list[Session] = []
    cap = cfg.session_cap
    for src, fl in by_src.items():
        fl.sort(key=lambda f: f.ts)
        cur: Session | None = None
        last_ts = act = key = None
        for f in fl:
            fresh = cur is None or (f.ts - last_ts) > cfg.idle_gap
            if fresh:
                act = f.ts                        # start of the activity period
            g = ("h", act)
            if cap:
                b = math.floor(f.ts / cap) * cap  # grid point at or before this flow
                if b - act >= cfg.window:
                    g = ("b", b)
            if fresh or g != key:
                if cur is not None:
                    sessions.append(cur)
                cur = Session(entity=src, start=f.ts)
                key = g
            last_ts = f.ts
            if cfg.window and f.ts - cur.start > cfg.window:
                cur.truncated_flows += 1
            else:
                cur.flows.append(f)
        if cur is not None:
            sessions.append(cur)

    sessions = [s for s in sessions if len(s.flows) >= cfg.min_flows]
    sessions.sort(key=lambda s: s.start)
    return sessions
