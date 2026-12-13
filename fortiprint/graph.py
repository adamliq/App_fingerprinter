"""Graph view of sessions: Host -[STARTED]-> Session -[CONNECTED {service}]-> Peer.

In PLoB the graph (Neo4j) is the source of truth that analysts and the AI
pull context from. Here we build the same shape in memory, use it to give the
analyst a compact edge table, and can export it as Cypher for Neo4j.
"""
from __future__ import annotations

import json

from .aggregate import SessionAgg


def edge_table(agg: SessionAgg, limit: int = 40) -> list[dict]:
    """The most informative edges for an analyst: blocked/internal/high-volume first."""
    edges = list(agg.edges)
    edges.sort(key=lambda e: (-(e.blocked > 0), -e.internal, -(e.sent + e.rcvd)))
    out = [{
        "dst": e.dst, "service": e.service, "internal": e.internal, "flows": e.flows,
        "blocked": e.blocked, "sent": e.sent, "rcvd": e.rcvd,
        "offset_s": round(e.first - agg.start, 1),
    } for e in edges[:limit]]
    if len(edges) > limit:
        out.append({"note": f"{len(edges) - limit} more edges omitted"})
    return out


def to_cypher(aggs: list[SessionAgg], extra: dict[str, dict] | None = None) -> str:
    """Neo4j import script. `extra` maps session_id -> properties (e.g. anomaly info)."""
    q = json.dumps
    lines = ["CREATE CONSTRAINT host_ip IF NOT EXISTS FOR (h:Host) REQUIRE h.ip IS UNIQUE;",
             "CREATE CONSTRAINT session_id IF NOT EXISTS FOR (s:Session) REQUIRE s.id IS UNIQUE;"]
    for s in aggs:
        props = {"start": s.start, "end": s.end, "flows": s.flows, **(extra or {}).get(s.session_id, {})}
        prop_txt = ", ".join(f"s.{k} = {q(v)}" for k, v in props.items())
        lines.append(f"MERGE (h:Host {{ip: {q(s.entity)}}}) SET h.internal = true "
                     f"MERGE (s:Session {{id: {q(s.session_id)}}}) SET {prop_txt} "
                     f"MERGE (h)-[:STARTED]->(s);")
        for e in s.edges:
            lines.append(
                f"MATCH (s:Session {{id: {q(s.session_id)}}}) "
                f"MERGE (p:Host {{ip: {q(e.dst)}}}) SET p.internal = {q(e.internal)} "
                f"MERGE (s)-[c:CONNECTED {{service: {q(e.service)}}}]->(p) "
                f"SET c.flows = {e.flows}, c.blocked = {e.blocked}, c.sent = {e.sent}, c.rcvd = {e.rcvd}, "
                f"c.first = {e.first}, c.last = {e.last};")
    return "\n".join(lines) + "\n"
