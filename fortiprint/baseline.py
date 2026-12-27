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

from .aggregate import SessionAgg
from .config import subnet_of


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
        # Derived, never saved: subnet -> number of its addresses in peer_sources (destinations
        # with permitted traffic from any baseline source). Rebuilt by load().
        self.subnet_known: dict[str, int] = defaultdict(int)

    def update(self, agg: SessionAgg) -> None:
        h = self.hosts[agg.entity]
        h.sessions += 1
        h.first_seen = h.first_seen or agg.start
        h.last_seen = max(h.last_seen, agg.end)
        for e in agg.edges:
            if not e.ok:
                # Blocked attempts never become "normal" behaviour.
                continue
            h.peers.add(e.dst)
            h.peer_services.add(f"{e.dst}|{e.service}")
            h.services.add(e.service)
            net = subnet_of(e.dst)
            h.subnets.add(net)
            if e.dst not in self.peer_sources:
                self.subnet_known[net] += 1
            self.peer_sources[e.dst].add(agg.entity)

    def get(self, entity: str) -> HostProfile | None:
        return self.hosts.get(entity)

    def peer_popularity(self, dst: str, exclude: str | None = None) -> int:
        srcs = self.peer_sources.get(dst)
        if not srcs:
            return 0
        return len(srcs) - (1 if exclude in srcs else 0)

    def popularity_map(self, addresses) -> dict[str, int]:
        """{address: peer_popularity(address)} with no exclude: the baseline popularity snapshot a run takes before
        detection (campaigns, spec 3.14; popularityMap in profiles.js)."""
        return {d: len(self.peer_sources.get(d, ())) for d in addresses}

    def has_peer(self, dst: str) -> bool:
        """Did any baseline source have permitted traffic to dst?"""
        return dst in self.peer_sources

    def subnet_known_count(self, subnet: str) -> int:
        """Addresses of subnet (a subnet_of() string) with permitted traffic from any baseline source."""
        return self.subnet_known.get(subnet, 0)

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
            ps.subnet_known[subnet_of(k)] += 1
        return ps
