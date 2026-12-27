"""Campaigns in one run (spec 3.14): flagged sessions linked into groups that share a CLUSTER, an indicative external
address, a source IP and pattern, or a near-identical vector with a shared pattern. campaigns.js in the browser engine
is the same algorithm with the same JSON; tests/fixtures/campaigns holds hand-checked vectors both engines must equal.

Display only (spec 4.7): nothing here is read by triage, the prompt or the sort of analyse_all. Each member anomaly gets
`campaign` = {id, sources, days, reason}, a field of its own, never in `annotations` (which the prompt copies) and never
in `analysis`."""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import re
from datetime import datetime, timezone

from .analyst import LEVEL_RANK, PATTERNS, approved_on_day, pattern_matches
from .config import Config, entry_network, js_text
from .version import FORMAT_VERSION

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


def _cos_norms(a: list, b: list, na: float, nb: float) -> float:
    """cos with the squared norms given (summed in index order, as cos sums them): the same number."""
    dot, i, j, la, lb = 0.0, 0, 0, len(a), len(b)
    while i < la and j < lb:
        ia, ib = a[i][0], b[j][0]
        if ia == ib:
            dot += a[i][1] * b[j][1]
            i += 1
            j += 1
        elif ia < ib:
            i += 1
        else:
            j += 1
    if na == 0 or nb == 0:
        return 0.0
    return round(dot / (math.sqrt(na) * math.sqrt(nb)), 6)


def _sim_order(p: list) -> tuple:
    """A sim list's order: cosine descending, then sid."""
    return (-p[1], p[0])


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


# ================================================================== campaign history (spec 3.15, WP5)
# The flagged sessions of each analysis, kept for linking across days: in the browser the IndexedDB value
# campaign_history, in the CLI STATE/campaigns.json (detect --history). link_history / linkHistory in campaigns.js is the
# same pure function with the same JSON (tests/fixtures/campaigns/p14_history.json: hand-checked vectors both engines
# must equal). Display only, as campaigns in a run: nothing here is read by triage, the prompt or learning.
DAY = 86400
HISTORY_MAX_ENTRIES = 10000  # measured (WP5): link_history at 20,000 entries took over 2 s in Python
HISTORY_MAX_RUNS = 400
SIM_MIN = 0.90               # the lowest allowed campaign_similarity: pairs at or above it are kept, so a later threshold
MAX_SIM = 8                  # change needs no recomputation; at most this many per entry
_ENTRY_KEYS = ("sid", "entity", "start", "end", "day", "types", "cluster", "level", "score", "patterns", "dsts", "top",
               "intel", "approved", "vec", "source_key", "run", "basis", "k", "sim")
# the fingerprint settings whose change changes tokens (and so vectors): part of an entry's basis (3.15.4)
FINGERPRINT_KEYS = ("idle_gap", "window", "session_cap", "min_flows", "internal_nets", "sources", "min_history",
                    "rare_peer_max_sources", "burst_window", "burst_distinct", "sweep_hosts", "vscan_ports",
                    "lateral_hosts", "deny_ratio", "beacon_min_flows", "beacon_max_cv", "upload_bytes", "upload_ratio",
                    "retry_min_flows", "auth_repeat_flows", "broad_hosts", "broad_services", "min_timing_intervals")
_K_ID = re.compile(r"^K[0-9]{4,}$")


def sha12(text: str) -> str:
    """The first 12 hex digits of the SHA-256 of the text's UTF-8 bytes (sha12 in campaigns.js)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def canonical_json(v) -> str:
    """Sorted keys, no spaces, numbers as JavaScript writes them (1000 for 1000.0): the same text as canonicalJson in
    campaigns.js."""
    if v is None or isinstance(v, bool):
        return js_text(v)
    if isinstance(v, (int, float)):
        return js_text(v) if math.isfinite(v) else "null"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(canonical_json(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(f"{json.dumps(str(k), ensure_ascii=False)}:{canonical_json(v[k])}"
                              for k in sorted(v, key=str)) + "}"
    return "null"


def basis_of(baseline_id, cfg: Config) -> str:
    """baseline id | FORMAT_VERSION | settings hash (3.15.4). No baseline id ("unknown") turns L4 off for the entries."""
    bid = str(baseline_id) if baseline_id not in (None, "") else "unknown"
    return f"{bid}|{FORMAT_VERSION}|{sha12(canonical_json({k: getattr(cfg, k) for k in FINGERPRINT_KEYS}))}"


def approved_digest(cfg: Config) -> str:
    return sha12(canonical_json(cfg.approved_sources if isinstance(cfg.approved_sources, list) else []))


def history_cfg(cfg: Config) -> dict:
    """What a history was linked with (cfg_used): a state whose settings differ is relinked before it is shown."""
    return {"campaign_similarity": cfg.campaign_similarity, "campaign_history_days": cfg.campaign_history_days,
            "approved_digest": approved_digest(cfg)}


def run_key(source_key: str, frm, to, source_filter=None) -> str:
    """source_key|from|to|sha256(the sorted source IP filter, or "")[:12] (3.15.1)."""
    filt = ",".join(sorted(str(x) for x in source_filter)) if source_filter else ""
    return f"{source_key}|{js_text(frm)}|{js_text(to)}|{sha12(filt)}"


def analysed_days(sessions) -> dict:
    """{source IP: [UTC days its analysed sessions touch]} of a run (each session from its start's day to its end's)."""
    out: dict[str, set] = {}
    for s in sessions:
        ent, start, end = s
        d0, d1 = math.floor(start / DAY), math.floor(max(start, end) / DAY)
        days = out.setdefault(ent, set())
        for d in range(d0, min(d1, d0 + 366) + 1):
            days.add(utc_day(d * DAY))
    return {ip: sorted(days) for ip, days in out.items()}


def empty_history() -> dict:
    return {"v": 1, "next": 1, "cfg_used": None, "entries": [], "campaigns": [], "seen": {}, "runs": []}


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _strs(v) -> list:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _clean_entry(e):
    if not isinstance(e, dict):
        return None
    if not all(isinstance(e.get(k), str) for k in ("sid", "entity", "day", "source_key", "run", "basis")):
        return None
    if not (_num(e.get("start")) and _num(e.get("end"))):
        return None
    out = {"sid": e["sid"], "entity": e["entity"], "start": e["start"], "end": e["end"], "day": e["day"],
           "types": _strs(e.get("types")), "cluster": e["cluster"] if isinstance(e.get("cluster"), str) else None,
           "level": e["level"] if isinstance(e.get("level"), str) else None,
           "score": e["score"] if _num(e.get("score")) else None,
           "patterns": _strs(e.get("patterns")), "dsts": _strs(e.get("dsts")), "top": _strs(e.get("top")),
           "intel": _strs(e.get("intel")), "approved": e.get("approved") is True,
           "source_key": e["source_key"], "run": e["run"], "basis": e["basis"],
           "k": e["k"] if isinstance(e.get("k"), str) and _K_ID.match(e["k"]) else None,
           "sim": [[p[0], p[1]] for p in (e.get("sim") if isinstance(e.get("sim"), list) else [])
                   if isinstance(p, list) and len(p) == 2 and isinstance(p[0], str) and _num(p[1])]}
    v = e.get("vec")
    if isinstance(v, list) and all(isinstance(x, list) and len(x) == 2 and isinstance(x[0], int)
                                   and not isinstance(x[0], bool) and _num(x[1]) for x in v):
        out["vec"] = [[x[0], x[1]] for x in v]
    return out


def history_newer(stored) -> bool:
    """Whether a stored history was written by a newer version (a numeric v above 1): this version neither reads nor
    replaces it (the CLI and the browser leave it as it is and say so)."""
    return isinstance(stored, dict) and _num(stored.get("v")) and stored["v"] > 1


def clean_history(stored) -> dict:
    """A stored history as this version reads it (a copy: the input is never changed): anything that is not one is an
    empty history, and an entry, campaign, run or seen day it cannot read is left out."""
    if not isinstance(stored, dict) or stored.get("v") != 1:
        return empty_history()
    entries, seen_sids = [], set()
    for e in stored.get("entries") if isinstance(stored.get("entries"), list) else []:
        c = _clean_entry(e)
        if c is not None and c["sid"] not in seen_sids:
            seen_sids.add(c["sid"])
            entries.append(c)
    entries.sort(key=lambda e: (e["start"], e["sid"]))
    camps = []
    for c in stored.get("campaigns") if isinstance(stored.get("campaigns"), list) else []:
        if not (isinstance(c, dict) and isinstance(c.get("id"), str) and _K_ID.match(c["id"])):
            continue
        if isinstance(c.get("merged_into"), str):
            camps.append({"id": c["id"], "merged_into": c["merged_into"]})
        else:
            camps.append({k: c.get(k) for k in ("id", "first_day", "last_day", "sources", "sessions")})
    seen = {}
    raw_seen = stored.get("seen") if isinstance(stored.get("seen"), dict) else {}
    for sk, ips in raw_seen.items():
        if isinstance(sk, str) and isinstance(ips, dict):
            seen[sk] = {ip: sorted(set(_strs(days))) for ip, days in ips.items() if isinstance(ip, str)}
    runs = []
    for r in stored.get("runs") if isinstance(stored.get("runs"), list) else []:
        if isinstance(r, dict) and isinstance(r.get("key"), str) and isinstance(r.get("source_key"), str) \
                and _num(r.get("from")) and _num(r.get("to")):
            runs.append({"key": r["key"], "source_key": r["source_key"], "from": r["from"], "to": r["to"],
                         "at": r["at"] if _num(r.get("at")) else None,
                         "sources_analysed": r["sources_analysed"] if _num(r.get("sources_analysed")) else 0,
                         "source_filter": _strs(r.get("source_filter")) or None,
                         "approved_left_out": r["approved_left_out"] if _num(r.get("approved_left_out")) else 0,
                         "basis": r["basis"] if isinstance(r.get("basis"), str) else "unknown"})
    nxt = stored.get("next")
    nxt = nxt if isinstance(nxt, int) and not isinstance(nxt, bool) and nxt >= 1 else 1
    # never below an id already given out (ids are never reused)
    nxt = max([nxt] + [_knum(e["k"]) + 1 for e in entries if e["k"]] + [_knum(c["id"]) + 1 for c in camps])
    cu = stored.get("cfg_used")
    return {"v": 1, "next": nxt, "cfg_used": dict(cu) if isinstance(cu, dict) else None, "entries": entries,
            "campaigns": camps, "seen": seen, "runs": runs}


def _knum(k: str) -> int:
    return int(k[1:])


def _selector(source_filter):
    """Whether a source IP is in a run's selection: every source IP without a filter, else one its entries cover."""
    if not source_filter:
        return lambda ip: True
    nets = [entry_network(f) for f in source_filter]
    nets = [n for n in nets if n is not None]

    def sel(ip):
        try:
            a = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        return any(a.version == n.version and a in n for n in nets)
    return sel


def history_groups(entries: list[dict], similarity) -> tuple[list[dict], list[dict]]:
    """Links L1-L4 over the entries that are not approved, in (start, sid) order (3.15.3 step 5), and which groups
    qualify (step 6). L1: the same CLUSTER of the same run; L2: a shared indicative address (across source keys); L3: the
    same source IP and a pattern, within one source key; L4: a kept similarity pair (sim) at or above `similarity`.
    Returns (the linked entries, groups in order of their earliest member: {members (indexes), links, qualifies})."""
    kept = sorted((e for e in entries if not e["approved"]), key=lambda e: (e["start"], e["sid"]))
    n = len(kept)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    links: list[dict] = []

    def union(i, j, link):
        ri, rj = find(i), find(j)
        if ri == rj:
            return
        parent[max(ri, rj)] = min(ri, rj)
        links.append(link)

    first: dict[tuple, int] = {}
    for j, e in enumerate(kept):
        keys = []
        if e["cluster"] is not None:
            keys.append(("cluster", f"{e['run']}|{e['cluster']}", e["cluster"]))
        keys.extend(("address", d, d) for d in e["dsts"])
        keys.extend(("host_pattern", f"{e['source_key']}|{e['entity']}|{p}", f"{e['entity']}|{p}") for p in e["patterns"])
        for kind, ukey, key in keys:
            i = first.setdefault((kind, ukey), j)
            if i != j:
                union(i, j, {"a": kept[i]["sid"], "b": e["sid"], "kind": kind, "key": key})
    if similarity:
        idx = {e["sid"]: i for i, e in enumerate(kept)}
        pairs = []
        for j, e in enumerate(kept):
            for sid, c in e["sim"]:
                i = idx.get(sid)
                if i is not None and i != j and c >= similarity:
                    pairs.append((min(i, j), max(i, j), c))
        pairs.sort(key=lambda p: (p[0], p[1]))
        for a, b, c in pairs:
            if find(a) == find(b):
                continue
            shared = [p for p in kept[a]["patterns"] if p in kept[b]["patterns"]]
            if shared:
                union(a, b, {"a": kept[a]["sid"], "b": kept[b]["sid"], "kind": "similar", "key": shared[0], "cos": c})
    members: dict[int, list[int]] = {}
    for i in range(n):
        members.setdefault(find(i), []).append(i)
    # each link with the group of its first session, in the links' order (one pass: 10,000 entries are mostly groups of one)
    idx_of = {e["sid"]: i for i, e in enumerate(kept)}
    links_of: dict = {}
    for l in links:
        links_of.setdefault(find(idx_of[l["a"]]), []).append(l)
    groups = []
    for root in sorted(members):
        ms = members[root]
        es = [kept[i] for i in ms]
        groups.append({"members": ms, "links": links_of.get(root, []),
                       "qualifies": len({e["entity"] for e in es}) >= 2 or any("CLUSTER" in e["types"] for e in es)
                       or len({e["run"] for e in es}) >= 2})
    return kept, groups


def _finish(h: dict, entries: list[dict], cfg: Config, now, added: list[str] | None = None,
            analysed: tuple | None = None) -> dict:
    """Steps 2-8 of link_history (and the relink without a run, which has no added entries and no analysed days)."""
    days = cfg.campaign_history_days
    cutoff = None
    # 2. retention in data time: the newest data analysed (the newest entry's end or run row's end: a quiet fleet's later
    # analyses age what is held as flagged sessions would), at most a day after now (one far-future timestamp in a bad log
    # cannot age everything out); entries, run rows and seen days before it go; then the 10,000 newest entries by (end, sid)
    ends = [e["end"] for e in entries] + [r["to"] for r in h["runs"]]
    if ends:
        newest = min(max(ends), now + DAY)
        cutoff = newest - days * DAY
        entries = [e for e in entries if e["end"] >= cutoff]
    if len(entries) > HISTORY_MAX_ENTRIES:
        entries.sort(key=lambda e: (e["end"], e["sid"]))
        entries = entries[len(entries) - HISTORY_MAX_ENTRIES:]
    entries.sort(key=lambda e: (e["start"], e["sid"]))
    alive = {e["sid"] for e in entries}
    for e in entries:
        e["sim"] = [p for p in e["sim"] if p[0] in alive]
    # 3. the similarity cache: each added entry with a vector against every kept one with a vector, the same source key
    # and basis (a known baseline) and a shared pattern; a pair at or above SIM_MIN is kept in the newer entry's sim (its 8
    # best, by -cos then sid). The candidates come from one index by (source key, basis, pattern), each entry's squared
    # norm is summed once (as cos sums it: the same cosine), and each newer entry's new pairs are kept to its best few
    # while they are found (exact: a pair outside the best 8 new ones cannot be in the best 8 at the end)
    if added:
        order = {e["sid"]: i for i, e in enumerate(entries)}
        by_sid = {e["sid"]: e for e in entries}
        new = set(added)

        def known(e: dict) -> bool:
            return "vec" in e and bool(e["patterns"]) and not e["basis"].startswith("unknown|")

        bucket: dict = {}
        norm: dict = {}
        dense: dict = {}  # id(entry) -> (its indexes, its values), for a vector whose indexes rise strictly (stored_vec's)
        for y in entries:
            if not known(y):
                continue
            nb = 0.0
            for _, v in y["vec"]:
                nb += v * v
            norm[id(y)] = nb
            ix = [q[0] for q in y["vec"]]
            if all(ix[k] < ix[k + 1] for k in range(len(ix) - 1)):
                dense[id(y)] = (ix, [q[1] for q in y["vec"]])
            for p in dict.fromkeys(y["patterns"]):
                bucket.setdefault((y["source_key"], y["basis"], p), []).append(y)
        acc: dict = {}  # id(newer) -> [newer, older sids of its stored pairs found again, its best new pairs]

        def keep(newer: dict, older: dict, c: float) -> None:
            r = acc.get(id(newer))
            if r is None:
                r = acc[id(newer)] = [newer, set(), []]
            if any(q[0] == older["sid"] for q in newer["sim"]):
                r[1].add(older["sid"])
            r[2].append([older["sid"], c])
            if len(r[2]) >= 8 * MAX_SIM:
                r[2].sort(key=_sim_order)
                del r[2][MAX_SIM:]

        for x in sorted((by_sid[s] for s in new if s in by_sid), key=lambda e: order[e["sid"]]):
            if not known(x):
                continue
            done: set = set()
            ox, na = order[x["sid"]], norm[id(x)]
            xd = dense.get(id(x))
            xget = dict(zip(*xd)).get if xd else None
            for p in dict.fromkeys(x["patterns"]):
                for y in bucket.get((x["source_key"], x["basis"], p), ()):
                    if y is x or id(y) in done:
                        continue
                    done.add(id(y))
                    oy = order[y["sid"]]
                    if y["sid"] in new and oy < ox:
                        continue
                    yd = dense.get(id(y))
                    if xget is not None and yd is not None:
                        # both indexes rise strictly: the merge's products in the same order (y's matching indexes)
                        dot = 0.0
                        for i, v in zip(*yd):
                            a = xget(i)
                            if a is not None:
                                dot += a * v
                        nb = norm[id(y)]
                        c = 0.0 if na == 0 or nb == 0 else round(dot / (math.sqrt(na) * math.sqrt(nb)), 6)
                    else:
                        c = _cos_norms(x["vec"], y["vec"], na, norm[id(y)])
                    if c < SIM_MIN:
                        continue
                    if ox > oy:
                        keep(x, y, c)
                    else:
                        keep(y, x, c)
        for e, over, top in acc.values():
            e["sim"] = sorted([q for q in e["sim"] if q[0] not in over] + top, key=_sim_order)[:MAX_SIM]
    # 4. approved, from the current list on each entry's own day (never the wall clock)
    for e in entries:
        e["approved"] = approved_on_day(cfg, e["entity"], e["start"])
    # 5-6. links and which groups qualify
    kept, groups = history_groups(entries, cfg.campaign_similarity)
    # 7. ids: K numbers are never reused; a group keeps the smallest id its members own (by number) that no earlier group
    # took, else gets a new one; the other ids it owned become stubs (merged_into), kept while their target lives
    nxt = h["next"]
    live: dict[str, int] = {}
    owned_of = []
    for gi, g in enumerate(groups):
        owned = sorted({kept[i]["k"] for i in g["members"] if kept[i]["k"]}, key=_knum)
        owned_of.append(owned)
        if not g["qualifies"]:
            continue
        gid = next((k for k in owned if k not in live), None)
        if gid is None:
            gid = f"K{nxt:04d}"
            nxt += 1
        live[gid] = gi
    gid_of = {gi: k for k, gi in live.items()}
    stubs: dict[str, str] = {}
    for gi, g in enumerate(groups):
        if gi in gid_of:
            for k in owned_of[gi]:
                if k not in live and k not in stubs:
                    stubs[k] = gid_of[gi]
    old = {c["id"]: c["merged_into"] for c in h["campaigns"] if "merged_into" in c}

    def resolve(t):
        for _ in range(len(old) + len(stubs) + 1):
            if t in live:
                return t
            t = stubs.get(t, old.get(t))
            if t is None:
                return None
        return None
    for k, t in old.items():
        if k not in live and k not in stubs:
            r = resolve(t)
            if r is not None:
                stubs[k] = r
    for e in entries:
        e["k"] = None
    camps = []
    for k, gi in live.items():
        ms = [kept[i] for i in groups[gi]["members"]]
        for e in ms:
            e["k"] = k
        camps.append({"id": k, "first_day": min(e["day"] for e in ms), "last_day": max(e["day"] for e in ms),
                      "sources": len({e["entity"] for e in ms}), "sessions": len(ms)})
    camps.extend({"id": k, "merged_into": t} for k, t in stubs.items())
    camps.sort(key=lambda c: _knum(c["id"]))
    # 8. seen (the days each source IP with an entry was analysed), runs and cfg_used
    seen = h["seen"]
    if analysed:
        sk, by_ip = analysed
        has = {e["entity"] for e in entries if e["source_key"] == sk}
        mine = seen.setdefault(sk, {})
        for ip, ds in by_ip.items():
            if ip in has:
                mine[ip] = sorted(set(mine.get(ip, [])) | set(ds))
    cut_day = utc_day(cutoff) if cutoff is not None else None
    with_entry: dict[str, set] = {}
    for e in entries:
        with_entry.setdefault(e["source_key"], set()).add(e["entity"])
    out_seen = {}
    for sk in sorted(seen):
        ips = {ip: [d for d in ds if cut_day is None or d >= cut_day] for ip, ds in seen[sk].items()
               if ip in with_entry.get(sk, ())}
        ips = {ip: ds for ip, ds in ips.items() if ds}
        if ips:
            out_seen[sk] = ips
    runs = [r for r in h["runs"] if cutoff is None or r["to"] >= cutoff]
    runs.sort(key=lambda r: (r["to"], r["key"]))
    runs = runs[max(0, len(runs) - HISTORY_MAX_RUNS):]
    runs.sort(key=lambda r: (r["from"], r["to"], r["key"]))
    return {"v": 1, "next": nxt, "cfg_used": history_cfg(cfg), "entries": entries, "campaigns": camps,
            "seen": out_seen, "runs": runs}


def link_history(stored, run_entries: list[dict], run_meta: dict, cfg: Config, now) -> dict:
    """The campaign history after a run (3.15.3; pure: `now` is an input, nothing given is changed). run_entries: the
    run's campaign entries (3.14); run_meta: {key, source_key, from, to, at, basis, source_filter (list or None),
    sources_analysed, analysed: {source IP: [UTC days]}}.
    1. Replace: stored entries with the sid of a run entry go (a re-score; the run entry keeps their K id), and so do those
       of the run's source key that start in [from, to) from a source IP in the run's selection (a re-analysis of the
       range replaces what was there, sessions it no longer flags included); the run's row replaces the one of its key.
    2-8: _finish (retention, similarity cache, approved, links, qualify, ids, seen, runs, cfg_used)."""
    h = clean_history(stored)
    sk, frm, to = run_meta["source_key"], run_meta["from"], run_meta["to"]
    selected = _selector(run_meta.get("source_filter"))
    run_sids = {e["sid"] for e in run_entries}
    inherited = {e["sid"]: e["k"] for e in h["entries"] if e["sid"] in run_sids and e["k"]}
    entries = []
    for e in h["entries"]:
        if e["sid"] in run_sids:
            continue  # (a)
        if e["source_key"] == sk and frm <= e["start"] < to and selected(e["entity"]):
            continue  # (b)
        e["sim"] = [p for p in e["sim"] if p[0] not in run_sids]
        entries.append(e)
    added = []
    for re_ in run_entries:
        e = {k: copy.deepcopy(re_[k]) for k in _ENTRY_KEYS if k in re_}
        e.update(source_key=sk, run=run_meta["key"], basis=run_meta["basis"], k=inherited.get(re_["sid"]), sim=[])
        added.append(e)
    entries.extend(added)
    filt = sorted(str(x) for x in run_meta["source_filter"]) if run_meta.get("source_filter") else None
    row = {"key": run_meta["key"], "source_key": sk, "from": frm, "to": to, "at": run_meta.get("at"),
           "sources_analysed": run_meta.get("sources_analysed", 0), "source_filter": filt,
           "approved_left_out": sum(1 for e in run_entries if approved_on_day(cfg, e["entity"], e["start"])),
           "basis": run_meta["basis"]}
    h["runs"] = [r for r in h["runs"] if r["key"] != row["key"]] + [row]  # (c)
    return _finish(h, entries, cfg, now, [e["sid"] for e in added], (sk, run_meta.get("analysed") or {}))


def relink_history(stored, cfg: Config, now) -> dict:
    """The stored history linked again with the current settings, without a run (3.15.3 steps 2 and 4-8): after a change
    of approved_sources, campaign_similarity or campaign_history_days."""
    h = clean_history(stored)
    return _finish(h, h["entries"], cfg, now)


def history_stale(h: dict, cfg: Config) -> bool:
    """Whether the history was linked with other settings than cfg's (it is relinked before it is shown)."""
    return h.get("cfg_used") != history_cfg(cfg)


def history_campaigns(h: dict) -> list[dict]:
    """The campaigns of a linked history, as full objects (the in-run campaign's fields, id = the K id), by number: the
    links are computed again from the stored entries with the settings they were linked with (cfg_used), so they are the
    ones link_history made. Each also has runs (its members' run keys) and source_keys."""
    sim = (h.get("cfg_used") or {}).get("campaign_similarity") or 0
    kept, groups = history_groups(h["entries"], sim)
    out = []
    for g in groups:
        ms = [kept[i] for i in g["members"]]
        k = ms[0]["k"]
        if not g["qualifies"] or not k:
            continue
        ls = g["links"]
        held: dict[str, int] = {}
        for m in ms:
            for d in m["dsts"]:
                held[d] = held.get(d, 0) + 1
        dsts = sorted((d for d, c in held.items() if c >= 2), key=lambda d: (-held[d], addr_key(d)))
        patterns = [p for p in PATTERNS if any(p in m["patterns"] for m in ms)]
        levels = [m["level"] for m in ms if isinstance(m["level"], str)]
        scores = [m["score"] for m in ms if _num(m["score"])]
        out.append({
            "id": k, "sids": [m["sid"] for m in ms], "sources": sorted({m["entity"] for m in ms}, key=addr_key),
            "days": sorted({m["day"] for m in ms}), "patterns": patterns, "dsts": dsts,
            "intel": sorted({x for m in ms for x in m["intel"]}), "links": ls,
            "cluster_only": all(l["kind"] == "cluster" for l in ls) and not dsts and not patterns,
            "max_level": max(levels, key=lambda x: LEVEL_RANK.get(x, -1)) if levels else None,
            "max_score": max(scores) if scores else None,
            "first": min(m["start"] for m in ms), "last": max(m["end"] for m in ms),
            "runs": sorted({m["run"] for m in ms}), "source_keys": sorted({m["source_key"] for m in ms}),
        })
    out.sort(key=lambda c: _knum(c["id"]))
    return out


def run_days(r: dict) -> list[str]:
    """The UTC days a run row covers, from its start to its end (at most 401)."""
    d0, d1 = math.floor(r["from"] / DAY), math.floor(max(r["from"], r["to"] - 1) / DAY)
    return [utc_day(d * DAY) for d in range(d0, min(d1, d0 + 400) + 1)]


def history_days(h: dict) -> list[str]:
    """The UTC data days the history holds: those its runs cover (from their start to their end), else its entries'."""
    days = set()
    for r in h["runs"]:
        days.update(run_days(r))
    if not days:
        days = {e["day"] for e in h["entries"]}
    return sorted(days)


def history_linked_by(c: dict) -> list[str]:
    """What links a campaign across days, in words (the Campaigns tab and the CLI; historyLinkedBy in campaigns.js): each
    shared address, "same CLUSTER" (CLUSTER ids restart in every run, so none is named), "same source IP and pattern" and
    the first similarity link, each once."""
    words = [f"shared {d}" for d in c["dsts"]]
    if any(l["kind"] == "cluster" for l in c["links"]):
        words.append("same CLUSTER")
    if any(l["kind"] == "host_pattern" for l in c["links"]):
        words.append("same source IP and pattern")
    sim = next((l for l in c["links"] if l["kind"] == "similar"), None)
    if sim:
        words.append(link_words(sim))
    return words


def history_line(c: dict) -> str:
    """'  K0003  8 source IPs over 3 days (2026-11-07 → 2026-11-09): shared 185.220.101.47; same CLUSTER' (the CLI)."""
    n, d = len(c["sources"]), len(c["days"])
    span = c["days"][0] if d == 1 else f"{c['days'][0]} → {c['days'][-1]}"
    tag = " (cluster only)" if c["cluster_only"] else " (one source, routine pattern)" if routine_only(c) else ""
    return (f"  {c['id']}  {n} source IP{'' if n == 1 else 's'} over {d} day{'' if d == 1 else 's'} ({span}): "
            f"{'; '.join(history_linked_by(c)) or 'same CLUSTER'}{tag}")
