"""Campaigns in one run (spec 3.14): flagged sessions linked into groups that share a CLUSTER, an indicative external
address, a source IP and pattern, or a near-identical vector with a shared pattern. campaigns.js in the browser engine
is the same algorithm with the same JSON; tests/fixtures/campaigns holds hand-checked vectors both engines must equal.

Display only (spec 4.7): nothing here is read by triage, the prompt or the sort of analyse_all. Each member anomaly gets
`campaign` = {id, sources, days, reason}, a field of its own, never in `annotations` (which the prompt copies) and never
in `analysis`."""
from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone

from .analyst import LEVEL_RANK, PATTERNS, approved_on_day, pattern_matches
from .config import Config

# The address guard (relative to the run): an address is kept when at most max(MIN_SOURCES, n_src * SHARE_PCT // 100)
# source IPs of the run reached it, or when at least FLAGGED_SHARE of those that did have a flagged session.
CAMPAIGN_DST_MIN_SOURCES = 5
CAMPAIGN_DST_SHARE_PCT = 2
CAMPAIGN_DST_FLAGGED_SHARE = 0.5
# The similarity links (L4) compare every pair of entries with a vector, so their cost grows with the square of that
# number: above this many, L4 is skipped for the run and the output says so (similar_skipped). Normal runs hold far fewer
# (19 flagged sessions at 2,500 hosts, 100 at 20,000); a run against a mismatched baseline can flag thousands.
CAMPAIGN_SIMILAR_MAX = 2000
MAX_DSTS = 8    # indicative addresses kept per entry
MAX_TOP = 5     # top external destinations per entry (display only)
MAX_INTEL = 8   # intel keys per entry (display only)

LINK_KINDS = ("cluster", "address", "host_pattern", "similar")
ROUTINE_PATTERN = "management_service_access"
_PATTERN_ORDER = {k: i for i, k in enumerate(PATTERNS)}


# ------------------------------------------------------------------ helpers
def addr_key(s):
    """Numeric address order (ipCompare in worker/threats.js): IPv4 before IPv6, each by value; text that is no address
    after both, by code point."""
    try:
        a = ipaddress.ip_address(s.strip() if isinstance(s, str) else s)
        return (0 if a.version == 4 else 1, int(a), s)
    except (ValueError, TypeError, AttributeError):
        return (2, 0, str(s))


def utc_day(t) -> str:
    return datetime.fromtimestamp(math.floor(t), tz=timezone.utc).date().isoformat()


def sparse_vec(row) -> list:
    """A dense vector row as the index-sorted [[index, value], ...] an entry stores: values rounded to 6 decimals, the
    ones that round to 0 left out (the browser's sparse vectors hold only non-zero values)."""
    out = []
    for i, v in enumerate(row):
        r = round(float(v), 6)
        if r != 0:
            out.append([i, r])
    return out


def cos(a: list, b: list) -> float:
    """Cosine of two stored vectors, rounded to 6 decimals: float64, dot by one merge in index order, each norm by summing
    squares in index order, left to right (cosine in campaigns.js gives the same value)."""
    dot, i, j = 0.0, 0, 0
    while i < len(a) and j < len(b):
        ia, ib = a[i][0], b[j][0]
        if ia == ib:
            dot += a[i][1] * b[j][1]
            i += 1
            j += 1
        elif ia < ib:
            i += 1
        else:
            j += 1
    na = 0.0
    for _, v in a:
        na += v * v
    nb = 0.0
    for _, v in b:
        nb += v * v
    if na == 0 or nb == 0:
        return 0.0
    return round(dot / (math.sqrt(na) * math.sqrt(nb)), 6)


def _usable_intel(anomaly: dict) -> list[dict]:
    """The usable matches of a destination (contacted or attempted) in anomaly.intel (set by WP7's attach_intel when
    there is one), in their stored order; a common address (3.3.2) never links."""
    intel = anomaly.get("intel")
    matches = intel.get("matches") if isinstance(intel, dict) else None
    return [m for m in (matches if isinstance(matches, list) else [])
            if isinstance(m, dict) and m.get("usable") is True and m.get("role") in ("contacted", "attempted")
            and isinstance(m.get("address"), str) and m.get("common") is not True]


def _intel_keys(anomaly: dict) -> list[str]:
    keys = []
    for m in _usable_intel(anomaly):
        for r in m.get("refs") or []:
            k = r.get("key") if isinstance(r, dict) else None
            if isinstance(k, str) and k not in keys:
                keys.append(k)
    return keys[:MAX_INTEL]


def _ext_flows(agg) -> dict:
    """The session's flows per external destination (its edges merged)."""
    out: dict[str, int] = {}
    for e in (agg.edges if agg is not None else []):
        if not e.internal:
            out[e.dst] = out.get(e.dst, 0) + e.flows
    return out


def is_flagged(a: dict) -> bool:
    return "OUTLIER" in a.get("types", ()) or "CLUSTER" in a.get("types", ())


def dst_sources(aggs, candidates, flagged_ips) -> dict:
    """{address: [srcs, flagged_srcs]} for the candidate addresses: the distinct source IPs of the run with an edge to it
    (any outcome), and how many of them have a flagged session. One pass over the aggregates."""
    cand = set(candidates)
    seen: dict[str, set] = {d: set() for d in cand}
    for a in aggs:
        for e in a.edges:
            if e.dst in cand:
                seen[e.dst].add(a.entity)
    return {d: [len(s), sum(1 for x in s if x in flagged_ips)] for d, s in seen.items()}


def guard_keeps(srcs: int, flagged_srcs: int, n_src: int) -> bool:
    """The address guard: few source IPs of the run reached it, or at least half of those that did were flagged."""
    limit = max(CAMPAIGN_DST_MIN_SOURCES, n_src * CAMPAIGN_DST_SHARE_PCT // 100)
    return srcs <= limit or flagged_srcs >= CAMPAIGN_DST_FLAGGED_SHARE * srcs


# ------------------------------------------------------------------ entries
def campaign_entries(anomalies: list[dict], aggs, cfg: Config, pop: dict, vectors: dict | None = None) -> list[dict]:
    """One entry per flagged session (types hold OUTLIER or CLUSTER), in (start, sid) order. `aggs`: the run's analysed
    session aggregates; `pop`: the baseline popularity snapshot {address: source IPs in the baseline}, taken before
    detection; `vectors`: {session_id: dense or [[index, value]] vector} of the flagged sessions."""
    vectors = vectors or {}
    flagged = [a for a in anomalies if is_flagged(a)]
    by_sid = {a.session_id: a for a in aggs}
    n_src = len({a.entity for a in aggs})
    flagged_ips = {a["entity"] for a in flagged}
    common_at = cfg.rare_peer_max_sources + 2
    pre = []
    for a in flagged:
        flows = _ext_flows(by_sid.get(a["session_id"]))
        signals = a.get("signals") or []
        feats = a.get("features") or {}
        rare = next((s.get("details") or [] for s in signals if s.get("kind") == "rare_external_peer"), [])
        rank: dict[str, int] = {}

        def add(addrs, r, test_pop):
            for d in addrs:
                if not isinstance(d, str) or (test_pop and pop.get(d, 0) >= common_at):
                    continue
                rank[d] = min(rank.get(d, r), r)
        add([m["address"] for m in _usable_intel(a)], 0, True)
        add(feats.get("external_beacon_dsts") or [], 1, True)
        add(feats.get("upload_dsts") or [], 2, True)
        add(rare, 3, False)
        pre.append((a, flows, rank))
    cand = {d for _, _, rank in pre for d in rank}
    src = dst_sources(aggs, cand, flagged_ips)
    entries = []
    for a, flows, rank in pre:
        kept = [d for d in rank if guard_keeps(*src.get(d, [0, 0]), n_src)]
        kept.sort(key=lambda d: (rank[d], -flows.get(d, 0), addr_key(d)))
        top = sorted(flows, key=lambda d: (-flows[d], addr_key(d)))[:MAX_TOP]
        patterns = [m["key"] for m in pattern_matches(a.get("signals") or [], a.get("features") or {})]
        aa = (a.get("analysis") or {}).get("attack_assessment") or {}
        cl = a.get("cluster")
        e = {
            "sid": a["session_id"], "entity": a["entity"], "start": a["start"], "end": a["end"],
            "day": utc_day(a["start"]), "types": list(a["types"]),
            "cluster": cl["id"] if isinstance(cl, dict) and "CLUSTER" in a["types"] else None,
            "level": aa.get("level"), "score": aa.get("score"),
            "patterns": patterns, "dsts": kept[:MAX_DSTS], "top": top, "intel": _intel_keys(a),
            "approved": approved_on_day(cfg, a["entity"], a["start"]),
        }
        v = vectors.get(a["session_id"])
        if patterns and v is not None:
            e["vec"] = v if _is_sparse(v) else sparse_vec(v)
        entries.append(e)
    entries.sort(key=lambda e: (e["start"], e["sid"]))
    return entries


def _is_sparse(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, (list, tuple)) and len(x) == 2 for x in v)


# ------------------------------------------------------------------ links
def link_words(link: dict) -> str:
    """A link in words, as the Campaigns tab's Linked by column writes it (linkWords in campaigns.js)."""
    k = link["kind"]
    if k == "cluster":
        return f"same CLUSTER {link['key']}"
    if k == "address":
        return f"shared {link['key']}"
    if k == "host_pattern":
        return "same source IP and pattern"
    return f"similar sessions ({link['cos']:.2f})"


def linked_by(c: dict) -> list[str]:
    """What links a campaign, in words (the Campaigns tab's Linked by column, the CLI's campaign lines; linkedBy in
    campaigns.js): each CLUSTER of its links, each shared address (its dsts: a later member that shares an address with a
    group it already joined adds no link), "same source IP and pattern" and the first similarity link, each once."""
    words = []
    for l in c["links"]:
        if l["kind"] == "cluster" and link_words(l) not in words:
            words.append(link_words(l))
    words.extend(f"shared {d}" for d in c["dsts"])
    if any(l["kind"] == "host_pattern" for l in c["links"]):
        words.append("same source IP and pattern")
    sim = next((l for l in c["links"] if l["kind"] == "similar"), None)
    if sim:
        words.append(link_words(sim))
    return words


def link_entries(entries: list[dict], cfg: Config, similar_max: int = CAMPAIGN_SIMILAR_MAX) -> dict:
    """Link the entries (in (start, sid) order) into campaigns: {v: 1, campaigns, entries, approved_left_out}, and
    similar_skipped (the entries with a vector) when more than `similar_max` of the linked entries have one, so that L4
    was not run."""
    kept = [e for e in entries if not e["approved"]]
    left_out = len(entries) - len(kept)
    kept.sort(key=lambda e: (e["start"], e["sid"]))
    n = len(kept)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    links: list[dict] = []  # each union that joined two groups, in the order made

    def union(i, j, link):
        ri, rj = find(i), find(j)
        if ri == rj:
            return False
        parent[max(ri, rj)] = min(ri, rj)  # the root is always the earliest member
        links.append(link)
        return True

    first: dict[tuple, int] = {}
    for j, e in enumerate(kept):
        keys = []
        if e["cluster"] is not None:
            keys.append(("cluster", e["cluster"]))
        keys.extend(("address", d) for d in e["dsts"])
        keys.extend(("host_pattern", f"{e['entity']}|{p}") for p in e["patterns"])
        for kind, key in keys:
            i = first.setdefault((kind, key), j)
            if i != j:
                union(i, j, {"a": kept[i]["sid"], "b": e["sid"], "kind": kind, "key": key})
    thr = cfg.campaign_similarity
    with_vec = [i for i in range(n) if "vec" in kept[i]]
    similar_skipped = len(with_vec) if thr and len(with_vec) > similar_max else 0
    if thr and not similar_skipped:
        for x, i in enumerate(with_vec):
            a = kept[i]
            for j in with_vec[x + 1:]:
                b = kept[j]
                shared = [p for p in a["patterns"] if p in b["patterns"]]
                if not shared or find(i) == find(j):
                    continue
                c = cos(a["vec"], b["vec"])
                if c >= thr:
                    union(i, j, {"a": a["sid"], "b": b["sid"], "kind": "similar", "key": shared[0], "cos": c})
    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    idx = {e["sid"]: i for i, e in enumerate(kept)}
    campaigns = []
    for root in sorted(groups):
        members = groups[root]
        ms = [kept[i] for i in members]
        sources = sorted({m["entity"] for m in ms}, key=addr_key)
        if len(sources) < 2 and not any("CLUSTER" in m["types"] for m in ms):
            continue
        mine = set(members)
        ls = [l for l in links if idx[l["a"]] in mine]
        held: dict[str, int] = {}
        for m in ms:
            for d in m["dsts"]:
                held[d] = held.get(d, 0) + 1
        dsts = sorted((d for d, c in held.items() if c >= 2), key=lambda d: (-held[d], addr_key(d)))
        patterns = [p for p in PATTERNS if any(p in m["patterns"] for m in ms)]
        intel = sorted({k for m in ms for k in m["intel"]})
        levels = [m["level"] for m in ms if isinstance(m["level"], str)]
        scores = [m["score"] for m in ms if isinstance(m["score"], (int, float)) and not isinstance(m["score"], bool)]
        campaigns.append({
            "id": f"R{len(campaigns) + 1}",
            "sids": [m["sid"] for m in ms],
            "sources": sources,
            "days": sorted({m["day"] for m in ms}),
            "patterns": patterns,
            "dsts": dsts,
            "intel": intel,
            "links": ls,
            "cluster_only": all(l["kind"] == "cluster" for l in ls) and not dsts and not patterns,
            "max_level": max(levels, key=lambda x: LEVEL_RANK.get(x, -1)) if levels else None,
            "max_score": max(scores) if scores else None,
            "first": min(m["start"] for m in ms),
            "last": max(m["end"] for m in ms),
        })
    out = {"v": 1, "campaigns": campaigns, "entries": entries, "approved_left_out": left_out}
    if similar_skipped:
        out["similar_skipped"] = similar_skipped
    return out


def campaign_reason(c: dict, entries_by_sid: dict | None = None) -> str:
    """The campaign's first link in words; a campaign without a link (a CLUSTER member alone, its other members approved)
    names its CLUSTER."""
    if c["links"]:
        return link_words(c["links"][0])
    if entries_by_sid:
        cl = next((entries_by_sid[s]["cluster"] for s in c["sids"] if entries_by_sid[s]["cluster"]), None)
        if cl:
            return f"same CLUSTER {cl}"
    return "same CLUSTER"


def routine_only(c: dict) -> bool:
    """The badge "one source, routine pattern": one source IP, linked only by host_pattern or similar links through the
    routine pattern (management_service_access)."""
    return (len(c["sources"]) == 1 and bool(c["links"])
            and all(l["kind"] in ("host_pattern", "similar") for l in c["links"])
            and all((l["key"].rsplit("|", 1)[-1] if l["kind"] == "host_pattern" else l["key"]) == ROUTINE_PATTERN
                    for l in c["links"]))


def run_campaigns(report: dict, aggs, cfg: Config, pop: dict, vectors: dict | None = None,
                  similar_max: int = CAMPAIGN_SIMILAR_MAX) -> dict:
    """Campaigns of a detection run: report["campaigns"] and each member anomaly's `campaign` = {id, sources, days,
    reason}. Display only: nothing here changes an analysis or the order of the anomalies."""
    entries = campaign_entries(report.get("anomalies") or [], aggs, cfg, pop, vectors)
    out = link_entries(entries, cfg, similar_max)
    by_sid = {e["sid"]: e for e in entries}
    member = {}
    for c in out["campaigns"]:
        why = campaign_reason(c, by_sid)
        for s in c["sids"]:
            member[s] = {"id": c["id"], "sources": len(c["sources"]), "days": len(c["days"]), "reason": why}
    for a in report.get("anomalies") or []:
        a.pop("campaign", None)
        if a["session_id"] in member:
            a["campaign"] = member[a["session_id"]]
    report["campaigns"] = out
    return out


def popularity_snapshot(profiles, aggs) -> dict:
    """pop (3.3.2): the baseline popularity of every distinct external destination of the run's sessions, with no
    exclude. Taken before detection (learning changes the profiles)."""
    return profiles.popularity_map(sorted({e.dst for a in aggs for e in a.edges if not e.internal}))


# ------------------------------------------------------------------ texts (CLI)
def campaign_clause(reason: str) -> str:
    """The reason as the CLI's anomaly line writes it: "shares 185.220.101.47" for an address link."""
    return "shares " + reason[len("shared "):] if reason.startswith("shared ") else reason


def similar_skipped_text(n: int, limit: int = CAMPAIGN_SIMILAR_MAX) -> str:
    """The CLI's note for a run whose similarity links were skipped (the Campaigns tab writes the same words)."""
    return (f"Similar-session links were not looked for: {n:,} flagged sessions with a pattern, more than {limit:,}. "
            "The campaigns rest on CLUSTER, shared addresses and the same source IP and pattern.")


def campaign_lines(out: dict) -> list[str]:
    """The CLI's "Campaigns in this run" lines: id, source IPs, sessions, days, then what links it (linked_by); then a
    note when the similarity links were skipped (similar_skipped)."""
    by_sid = {e["sid"]: e for e in out["entries"]}
    lines = []
    for c in out["campaigns"]:
        words = linked_by(c) or [campaign_reason(c, by_sid)]
        n, k = len(c["sources"]), len(c["sids"])
        days = c["days"][0] if len(c["days"]) == 1 else f"{c['days'][0]} to {c['days'][-1]}"
        tag = " (cluster only)" if c["cluster_only"] else " (one source, routine pattern)" if routine_only(c) else ""
        lines.append(f"  {c['id']}  {n} source IP{'' if n == 1 else 's'}, {k} session{'' if k == 1 else 's'}, {days}: "
                     f"{'; '.join(words)}{tag}")
    if out.get("similar_skipped"):
        lines.append("  " + similar_skipped_text(out["similar_skipped"]))
    return lines
