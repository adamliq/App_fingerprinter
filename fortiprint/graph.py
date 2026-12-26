"""Graph view of sessions: Host -[STARTED]-> Session -[CONNECTED {service}]-> Peer.

In PLoB the graph (Neo4j) is the source of truth that analysts and the AI
pull context from. Here we build the same shape in memory, use it to give the
analyst a compact edge table, and can export it as Cypher for Neo4j.
"""
from __future__ import annotations

import json

from .aggregate import SessionAgg


def _edge_row(e, agg: SessionAgg, min_intervals: int) -> dict:
    """One connection: permitted (allowed) and blocked flows, first and last contact, and the
    timing (mean interval, CV) once the edge has at least min_intervals intervals."""
    timed = e.flows - 1 >= min_intervals
    return {
        "dst": e.dst, "service": e.service, "internal": e.internal, "flows": e.flows,
        "blocked": e.blocked, "sent": e.sent, "rcvd": e.rcvd,
        "offset_s": round(e.first - agg.start, 1),
        "allowed": e.flows - e.blocked,
        "last_s": round(e.last - agg.start, 1),
        "n_iv": e.flows - 1,
        "every_s": round(e.iv_mean, 1) if timed else None,
        "cv": None if (not timed or e.iv_cv is None) else round(e.iv_cv, 2),
    }


def _table_key(e, min_intervals: int) -> tuple:
    """Edges with measurable timing first, then permitted ones by bytes, then fully blocked ones by flows; ties by
    destination, then service. A scan's hundreds of one-flow blocked probes no longer push a large transfer or a
    timed connection out of the table."""
    return (e.flows - 1 < min_intervals, not e.ok, -(e.sent + e.rcvd) if e.ok else -e.flows, e.dst, e.service)


def edge_table(agg: SessionAgg, limit: int = 40, min_intervals: int = 5) -> list[dict]:
    """The most telling edges for an analyst (_table_key order), at most `limit`, with a note of how many are left out."""
    edges = sorted(agg.edges, key=lambda e: _table_key(e, min_intervals))
    out = [_edge_row(e, agg, min_intervals) for e in edges[:limit]]
    if len(edges) > limit:
        out.append({"note": f"{len(edges) - limit} more edges omitted"})
    return out


def edge_sequence(agg: SessionAgg, limit: int = 40, min_intervals: int = 5) -> list[dict]:
    """The first `limit` edges in first-contact order (the aggregate's edge order), as edge_table rows."""
    return [_edge_row(e, agg, min_intervals) for e in agg.edges[:limit]]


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
