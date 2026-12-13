"""Historical behaviour profiles used for the *Novelty* pillar.

Per source IP we remember which peers, services and subnets it has talked to.
Globally we remember how many distinct sources talk to each destination, so
that "first host in the company to ever contact X" can be detected.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .config import subnet_of
from .sessionize import Session


@dataclass
class HostProfile:
    sessions: int = 0
    peers: set[str] = field(default_factory=set)          # dstip
    peer_services: set[str] = field(default_factory=set)  # dstip|service
    services: set[str] = field(default_factory=set)       # service
    subnets: set[str] = field(default_factory=set)        # /24 of dst
    first_seen: float = 0.0
    last_seen: float = 0.0


class ProfileStore:
    def __init__(self) -> None:
        self.hosts: dict[str, HostProfile] = defaultdict(HostProfile)
        self.peer_sources: dict[str, set[str]] = defaultdict(set)  # dstip -> srcips

    def update(self, s: Session) -> None:
        h = self.hosts[s.entity]
        h.sessions += 1
        h.first_seen = h.first_seen or s.start
        h.last_seen = max(h.last_seen, s.end)
        for f in s.flows:
            if f.blocked:
                # Blocked attempts never become "normal" behaviour.
                continue
            svc = f.service
            h.peers.add(f.dstip)
            h.peer_services.add(f"{f.dstip}|{svc}")
            h.services.add(svc)
            h.subnets.add(subnet_of(f.dstip))
            self.peer_sources[f.dstip].add(s.entity)

    def get(self, entity: str) -> HostProfile | None:
        return self.hosts.get(entity)

    def peer_popularity(self, dst: str, exclude: str | None = None) -> int:
        srcs = self.peer_sources.get(dst)
        if not srcs:
            return 0
        return len(srcs) - (1 if exclude in srcs else 0)

    # --- persistence ----------------------------------------------------------
    def save(self, path: Path) -> None:
        data = {
            "hosts": {
                k: {
                    "sessions": v.sessions,
                    "peers": sorted(v.peers),
                    "peer_services": sorted(v.peer_services),
                    "services": sorted(v.services),
                    "subnets": sorted(v.subnets),
                    "first_seen": v.first_seen,
                    "last_seen": v.last_seen,
                }
                for k, v in self.hosts.items()
            },
            "peer_sources": {k: sorted(v) for k, v in self.peer_sources.items()},
        }
        path.write_text(json.dumps(data))

    @classmethod
    def load(cls, path: Path) -> "ProfileStore":
        ps = cls()
        data = json.loads(path.read_text())
        for k, v in data["hosts"].items():
            ps.hosts[k] = HostProfile(
                sessions=v["sessions"],
                peers=set(v["peers"]),
                peer_services=set(v["peer_services"]),
                services=set(v["services"]),
                subnets=set(v["subnets"]),
                first_seen=v["first_seen"],
                last_seen=v["last_seen"],
            )
        for k, v in data["peer_sources"].items():
            ps.peer_sources[k] = set(v)
        return ps
