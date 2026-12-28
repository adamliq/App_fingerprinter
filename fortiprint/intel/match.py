"""Matching listed addresses against a run (spec 3.3, 3.3.2; pure). splunk_app/src/engine/intel.js is the same
algorithm with the same JSON, and tests/fixtures/intel holds hand-checked vectors both engines must equal.

``Matcher(entries)``: an exact map (canonical address -> entry indices) and, per (version, prefix length) present among the
ranges, a map network -> entry indices; ``refs(addr)`` looks the address up once per distinct prefix length, memoised per
address string. ``match_run`` gives each analysed session its matches (``matches``: {address, role, flows, blocked, sent,
rcvd, first, last, services, refs, beacon, upload, common, ignored, ignore, usable, confidence}) and the run's refs,
listed addresses, common addresses, hits and counts. Only a usable match scores (spec 3.2.1): an exact, not shared ref, not
ignored on the match's day, on an address that is not common.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from .canon import canon_addr, parse_addr

ROLE_ORDER = {"source": 0, "contacted": 1, "attempted": 2}
MAX_MATCHES = 16
MAX_SERVICES = 5
MAX_REFS = 4
MAX_LISTED = 20000
MAX_HITS = 20000
MAX_HIT_SESSIONS = 8
REF_FIELDS = ("source", "label", "key", "entry", "kind", "shared", "weight", "confidence")


def addr_key(s):
    """Numeric address order (as addr_key in campaigns.py and addrCompare in campaigns.js): IPv4 before IPv6, each by
    value; text that is no address after both, by code point."""
    a = parse_addr(s)  # only what intel.js parseAddr reads (no zone id, no whitespace)
    return (2, 0, str(s)) if a is None else (0 if a.version == 4 else 1, int(a), s)


def utc_day(t) -> str | None:
    ok = isinstance(t, (int, float)) and not isinstance(t, bool) and 0 <= t < 253402300800
    return datetime.fromtimestamp(t, tz=timezone.utc).date().isoformat() if ok else None


class Matcher:
    """Exact and range lookups over a list of entries (spec 3.3, S9)."""

    def __init__(self, entries: list[dict]):
        self.entries = entries
        self.exact: dict[str, list[int]] = {}
        self.ranges: dict[tuple[int, int], dict[int, list[int]]] = {}
        for i, e in enumerate(entries):
            if e["kind"] == "exact":
                self.exact.setdefault(e["entry"], []).append(i)
            else:
                n = ipaddress.ip_network(e["entry"])
                self.ranges.setdefault((n.version, n.prefixlen), {}).setdefault(int(n.network_address), []).append(i)
        self.lengths = {v: sorted(p for (w, p) in self.ranges if w == v) for v in (4, 6)}
        self._memo: dict[str, tuple[int, ...]] = {}

    def refs(self, addr) -> tuple[int, ...]:
        """The indices of the entries that list a canonical address, ascending; () for None."""
        if addr is None:
            return ()
        r = self._memo.get(addr)
        if r is None:
            out = list(self.exact.get(addr, ()))
            if self.ranges:
                a = ipaddress.ip_address(addr)
                bits = 32 if a.version == 4 else 128
                n = int(a)
                for p in self.lengths[a.version]:
                    out.extend(self.ranges[(a.version, p)].get((n >> (bits - p)) << (bits - p), ()))
            r = tuple(sorted(set(out)))
            self._memo[addr] = r
        return r


def ignore_for(rules: list[dict], entry: dict, addr: str):
    """The first ignore rule that applies to a ref (`entry`) matched on `addr`: its id is the ref's key, or its range holds
    the address. Expiry is not checked here."""
    a = None
    for r in rules:
        kind, t = r["target"]
        if kind == "id":
            if entry["source"] == "builtin" and entry["key"] == t:
                return r
        else:
            a = a or ipaddress.ip_address(addr)
            if a.version == t.version and a in t:
                return r
    return None


def ignore_for_ref(rules: list[dict], entry: dict):
    """The ignore rule recorded on a run ref: its id is the ref's key, or its range holds the ref's whole entry."""
    n = ipaddress.ip_network(entry["entry"])
    for r in rules:
        kind, t = r["target"]
        if kind == "id":
            if entry["source"] == "builtin" and entry["key"] == t:
                return r
        elif n.version == t.version and n.subnet_of(t):
            return r
    return None


def _ignore_out(r) -> dict | None:
    return None if r is None else {"entry": r["entry"], "reason": r["reason"], "expires": r["expires"]}


def _active(r, day) -> bool:
    """An ignore rule applies on a UTC day through its expiry (a day after it: expired)."""
    return r is not None and not (r["expires"] and day is not None and day > r["expires"])


def intel_popularity(profiles, addresses) -> dict:
    """The baseline popularity snapshot `pop` of match_run (spec 3.3.2), keyed by canonical address: for each canonical
    address among `addresses` (the run's edge destinations and contact-row addresses, as logged), the number of distinct
    baseline sources with permitted traffic to it in any of its spellings seen here or in the canonical one (the profiles
    keep each address as it was logged). Addresses that are not canonical are left out: they never match. Read before
    detect() (learning changes the profiles). intelPopularity in intel.js is the same."""
    spellings: dict[str, set] = {}
    for d in addresses:
        c = canon_addr(d)
        if c is not None:
            spellings.setdefault(c, {c}).add(d)
    get = profiles.peer_sources.get  # never [d]: the store is a defaultdict, and a read must not add to it
    out = {}
    for c, names in spellings.items():
        found = [s for s in map(get, names) if s]
        out[c] = len(found[0]) if len(found) == 1 else len(set().union(*found))
    return out


def common_addresses(addrs, pop: dict, use: dict, n_src: int, rare_peer_max_sources: int) -> dict:
    """{address: [baseline_sources, run_sources]} of the addresses that are common (spec 3.3.2): pop >= max(3,
    rare_peer_max_sources + 2), or use > max(20, n_src * 2 // 100)."""
    lim_pop = max(3, rare_peer_max_sources + 2)
    lim_use = max(20, n_src * 2 // 100)
    out = {}
    for a in addrs:
        p, u = int(pop.get(a, 0) or 0), len(use.get(a, ()))
        if p >= lim_pop or u > lim_use:
            out[a] = [p, u]
    return out


def _services(by: dict) -> list[str]:
    return [s for s, _ in sorted(by.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_SERVICES]]


def _sum_edges(edges) -> tuple[dict, dict]:
    tot = {"flows": 0, "blocked": 0, "sent": 0, "rcvd": 0, "first": None, "last": None}
    svc: dict[str, int] = {}
    for e in edges:
        tot["flows"] += e.flows
        tot["blocked"] += e.blocked
        tot["sent"] += e.sent
        tot["rcvd"] += e.rcvd
        tot["first"] = e.first if tot["first"] is None else min(tot["first"], e.first)
        tot["last"] = e.last if tot["last"] is None else max(tot["last"], e.last)
        svc[e.service] = svc.get(e.service, 0) + e.flows
    return tot, svc


def match_order(m: dict):
    return (not m["usable"], ROLE_ORDER[m["role"]], -m["flows"], addr_key(m["address"]))


class _Run:
    """The state of one match_run: the matcher, the ignore rules, the common set and the canonical-address memo."""

    def __init__(self, entries, rules):
        self.entries = entries
        self.matcher = Matcher(entries)
        self.rules = rules
        self.common: dict = {}
        self._canon: dict = {}
        self.not_canonical: set = set()

    def canon(self, s):
        c = self._canon.get(s, False)
        if c is False:
            c = canon_addr(s)
            self._canon[s] = c
            if c is None:
                self.not_canonical.add(s)
        return c

    def match(self, addr, role, tot, svc, day) -> dict:
        refs = []
        ign = None
        usable_refs = []
        for i in self.matcher.refs(addr):
            e = self.entries[i]
            r = ignore_for(self.rules, e, addr)
            ignored = _active(r, day)
            if ignored and ign is None:
                ign = r
            refs.append({**{k: e[k] for k in REF_FIELDS}, "ignored": ignored})
            if e["kind"] == "exact" and not e["shared"] and not ignored:
                usable_refs.append(e)
        common = addr in self.common
        usable = bool(usable_refs) and not common
        return {"address": addr, "role": role, "flows": tot["flows"], "blocked": tot["blocked"], "sent": tot["sent"],
                "rcvd": tot["rcvd"], "first": tot["first"], "last": tot["last"], "services": _services(svc),
                "refs": refs, "beacon": False, "upload": False, "common": common,
                "common_sources": self.common.get(addr),
                "ignored": any(r["ignored"] for r in refs), "ignore": _ignore_out(ign), "usable": usable,
                "confidence": "normal" if usable and any(e["confidence"] == "normal" for e in usable_refs) else "low"}

    def usable_on(self, addr, day) -> bool:
        if addr in self.common:
            return False
        for i in self.matcher.refs(addr):
            e = self.entries[i]
            if e["kind"] == "exact" and not e["shared"] and not _active(ignore_for(self.rules, e, addr), day):
                return True
        return False


def _session_matches(run: _Run, agg) -> list[dict]:
    day = utc_day(agg.start)
    out = []
    ent = run.canon(agg.entity)
    if ent is not None and run.matcher.refs(ent):
        tot, svc = _sum_edges(agg.edges)
        tot["first"], tot["last"] = agg.start, agg.end
        out.append(run.match(ent, "source", tot, svc, day))
    by_dst: dict[str, list] = {}
    for e in agg.edges:
        d = run.canon(e.dst)
        if d is not None and run.matcher.refs(d):
            by_dst.setdefault(d, []).append(e)
    for d, edges in by_dst.items():
        tot, svc = _sum_edges(edges)
        out.append(run.match(d, "contacted" if tot["flows"] > tot["blocked"] else "attempted", tot, svc, day))
    out.sort(key=match_order)
    return out


def session_counts(matches: list[dict]) -> dict | None:
    """{o, t, s, n}: usable contacted, usable attempted, usable listed source, other listed addresses; None when all 0."""
    c = {"o": 0, "t": 0, "s": 0, "n": 0}
    for m in matches:
        if not m["usable"]:
            c["n"] += 1
        else:
            c[{"contacted": "o", "attempted": "t", "source": "s"}[m["role"]]] += 1
    return c if any(c.values()) else None


def _permitted_usable(matches) -> bool:
    return any(m["usable"] and (m["role"] == "contacted" or (m["role"] == "source" and m["flows"] > m["blocked"]))
               for m in matches)


def _add(h: dict, src: dict):
    h["flows"] += src["flows"]
    h["blocked"] += src["blocked"]
    h["sent"] += src["sent"]
    h["rcvd"] += src["rcvd"]
    h["first"] = src["first"] if h["first"] is None else min(h["first"], src["first"])
    h["last"] = src["last"] if h["last"] is None else max(h["last"], src["last"])


def _blank() -> dict:
    return {"flows": 0, "blocked": 0, "sent": 0, "rcvd": 0, "first": None, "last": None}


def match_run(aggs, entries: list[dict], rules: list[dict], cfg, *, contacts: dict | None = None, pop: dict | None = None,
              flagged=(), learned=()) -> dict:
    """Match the run: `aggs` the analysed sessions (every edge), `entries` the entries in use (exact entries and the
    ranges the guard kept), `rules` ignore_rules(cfg.intel_ignore), `contacts` contacts_from_flows' result (or None),
    `pop` the baseline popularity snapshot {canonical address: sources} (intel_popularity), `flagged` the anomalies'
    session ids, `learned` the session ids learned as clean. Returns {sessions: {session_id: matches (all, ordered)},
    run: {refs, listed, listed_more, common, hits, hits_more, counts, learned_with_listed, session_counts}}."""
    pop = pop or {}
    flagged, learned = set(flagged), set(learned)
    run = _Run(entries, rules)
    m = run.matcher
    entities = set()
    use: dict[str, set] = {}
    for a in aggs:
        ent = run.canon(a.entity)
        src = ent if ent is not None else a.entity  # a source counts once whatever its spelling (spec 3.2.2)
        entities.add(src)
        for e in a.edges:
            if e.flows > e.blocked:
                d = run.canon(e.dst)
                if d is not None and m.refs(d):
                    use.setdefault(d, set()).add(src)
    searched = set((contacts or {}).get("searched") or [])
    rows = []
    for r in (contacts or {}).get("rows") or []:
        listed_side = r["dst"] if r["dir"] == "out" else r["src"]
        la = run.canon(listed_side)
        if la is None:
            continue
        refs = m.refs(la)
        if not any(entries[i]["entry"] in searched for i in refs):
            continue  # listed only by entries that were not searched or ranges the guard dropped
        rows.append((r, la))
        if r["dir"] == "out" and r["flows"] > r["blocked"]:
            use.setdefault(la, set()).add(run.canon(r["src"]) or r["src"])
    listed_addrs = set(use)
    for a in aggs:
        ent = run.canon(a.entity)
        if ent is not None and m.refs(ent):
            listed_addrs.add(ent)
        for e in a.edges:
            d = run.canon(e.dst)
            if d is not None and m.refs(d):
                listed_addrs.add(d)
    for r, la in rows:
        listed_addrs.add(la)
    run.common = common_addresses(listed_addrs, pop, use, len(entities), cfg.rare_peer_max_sources)

    sessions: dict[str, list[dict]] = {}
    counts_rows = []
    hits: dict[tuple, dict] = {}
    learned_with = 0
    for a in aggs:
        ms = _session_matches(run, a)
        if not ms:
            continue
        sessions[a.session_id] = ms
        c = session_counts(ms)
        if c:
            counts_rows.append({"session_id": a.session_id, "entity": a.entity, "start": a.start,
                                "flagged": a.session_id in flagged, **c})
        if a.session_id in learned and _permitted_usable(ms):
            learned_with += 1
        peer = run.canon(a.entity) or a.entity
        for x in ms:
            if x["role"] == "source":
                by_peer: dict[str, list] = {}
                for e in a.edges:
                    by_peer.setdefault(run.canon(e.dst) or e.dst, []).append(e)
                for p, edges in by_peer.items():
                    tot, _ = _sum_edges(edges)
                    h = hits.setdefault((x["address"], p, "in"), {"s": _blank(), "c": None, "sessions": []})
                    _add(h["s"], tot)
                    if a.session_id not in h["sessions"]:
                        h["sessions"].append(a.session_id)
            else:
                h = hits.setdefault((x["address"], peer, "out"), {"s": _blank(), "c": None, "sessions": []})
                _add(h["s"], x)
                if a.session_id not in h["sessions"]:
                    h["sessions"].append(a.session_id)
    for r, la in rows:
        if r["dir"] == "out":
            key = (la, run.canon(r["src"]) or r["src"], "out")
        else:
            key = (la, run.canon(r["dst"]) or r["dst"], "in")
        h = hits.setdefault(key, {"s": None, "c": None, "sessions": []})
        if h["c"] is None:
            h["c"] = _blank()
        _add(h["c"], r)

    hit_list = []
    for (addr, peer, d), h in hits.items():
        s, c = h["s"] if h["s"] is not None and h["s"]["first"] is not None else None, h["c"]
        if s is not None and c is not None:
            tot = {k: max(s[k], c[k]) for k in ("flows", "blocked", "sent", "rcvd")}
            tot["first"], tot["last"] = min(s["first"], c["first"]), max(s["last"], c["last"])
            window = "both"
        else:
            tot, window = (s, "analysed") if s is not None else (c, "range")
        day = utc_day(tot["first"])
        refs = m.refs(addr)
        ignored = any(_active(ignore_for(rules, entries[i], addr), day) for i in refs)
        hit_list.append({"addr": addr, "peer": peer, "dir": d,
                         "outcome": "permitted" if tot["flows"] > tot["blocked"] else "attempted", "window": window,
                         "flows": tot["flows"], "blocked": tot["blocked"], "sent": tot["sent"], "rcvd": tot["rcvd"],
                         "first": tot["first"], "last": tot["last"], "sessions": h["sessions"][:MAX_HIT_SESSIONS],
                         "usable": run.usable_on(addr, day), "common": addr in run.common, "ignored": ignored})
    hit_list.sort(key=lambda h: (not h["usable"], h["outcome"] != "permitted", -h["flows"], addr_key(h["addr"]),
                                 addr_key(h["peer"]), h["dir"]))

    # listed addresses: usable first, then by flows (their hits), then the address
    flows_of: dict[str, int] = {}
    usable_of: dict[str, bool] = {}
    for h in hit_list:
        flows_of[h["addr"]] = flows_of.get(h["addr"], 0) + h["flows"]
        usable_of[h["addr"]] = usable_of.get(h["addr"], False) or h["usable"]
    order = sorted(listed_addrs, key=lambda x: (not usable_of.get(x, False), -flows_of.get(x, 0), addr_key(x)))
    kept_addrs = order[:MAX_LISTED]
    ref_index: dict[int, int] = {}
    ref_list: list[dict] = []
    listed: dict[str, list[int]] = {}
    for x in sorted(kept_addrs, key=addr_key):
        idx = sorted(m.refs(x), key=lambda i: (entries[i]["kind"] != "exact",
                                               -ipaddress.ip_network(entries[i]["entry"]).prefixlen, i))[:MAX_REFS]
        out = []
        for i in idx:
            if i not in ref_index:
                ref_index[i] = -1
            out.append(i)
        listed[x] = out
    for i in sorted(ref_index):
        ref_index[i] = len(ref_list)
        e = entries[i]
        ref_list.append({**{k: e[k] for k in REF_FIELDS}, "ignore": _ignore_out(ignore_for_ref(rules, e))})
    listed = {x: [ref_index[i] for i in v] for x, v in listed.items()}

    # counts (the CLI's summary line and tile 7)
    analysed = entities
    permitted_src, attempted_src = set(), set()
    flagged_entities = {run.canon(a.entity) or a.entity for a in aggs if a.session_id in flagged}  # as the hits' peers
    inbound, contact_only = set(), set()
    for h in hit_list:
        if h["dir"] == "out":
            if h["peer"] not in analysed:
                contact_only.add(h["peer"])
            if h["usable"]:
                (permitted_src if h["outcome"] == "permitted" else attempted_src).add(h["peer"])
        elif h["usable"]:
            inbound.add(h["addr"])
    listed_sources = {x["address"] for ms in sessions.values() for x in ms if x["role"] == "source" and x["usable"]}
    counts = {"sources_permitted": len(permitted_src),
              "sources_permitted_flagged": len(permitted_src & flagged_entities),
              "sources_attempted_only": len(attempted_src - permitted_src),
              "listed_sources": len(listed_sources), "inbound_addresses": len(inbound),
              "common_addresses": len(run.common), "contact_only_sources": len(contact_only),
              "sessions": len(sessions), "anomalies": sum(1 for s in sessions if s in flagged),
              "not_canonical": len(run.not_canonical)}
    counts_rows.sort(key=lambda r: r["session_id"])
    return {"sessions": sessions,
            "run": {"refs": ref_list, "listed": listed, "listed_more": len(order) - len(kept_addrs),
                    "common": {x: run.common[x] for x in sorted(run.common, key=addr_key)},
                    "hits": hit_list[:MAX_HITS], "hits_more": max(0, len(hit_list) - MAX_HITS), "counts": counts,
                    "learned_with_listed": learned_with, "session_counts": counts_rows}}


# ------------------------------------------------------------------ a run's intel (the CLI; the worker in intel.js)
def intel_sources(cfg, *, builtin: list[dict] | None = None, builtin_info: dict | None = None,
                  lookups: list[dict] = (), egress=None) -> dict:
    """The entries of a run and its sources (report["intel"]["sources"]): `builtin` the built-in entries when the list is
    on (None: off), `builtin_info` table_info(), `lookups` [{name, label, rows, fetched_at}] (CLI CSV files or a Splunk
    lookup), `egress` the shared egress ranges. Returns {sources, entries, rules, table}."""
    from .egress import EGRESS
    from .entries import build_lookup_entries, ignore_rules, typed_entries
    egress = EGRESS if egress is None else egress
    sources, entries = [], []

    def source(key, label, status, n, rejected=None, wu=0, tu=0, tag=None, at=None, rows=None):
        return {"key": key, "label": label, "status": status, "reason": "off" if status == "off" else None, "reasons": [],
                "entries": n, "rejected": rejected or {}, "weight_unreadable": wu, "time_unreadable": tu,
                "looked_up": None, "of": None, "listed": 0, "tag": tag, "at": at, **({"rows": rows} if rows is not None else {})}

    on = builtin is not None
    sources.append(source("builtin", "CISA ARTEX", "ok" if on else "off", len(builtin) if on else 0,
                          tag=(builtin_info or {}).get("tag")))
    entries.extend(builtin or [])
    lst = cfg.intel_list if isinstance(cfg.intel_list, list) else []
    t = typed_entries(lst, cfg.intel_min_weight, egress)
    sources.append(source("typed", "your list", "ok" if lst else "off", len(t["entries"]), t["rejected"]))
    entries.extend(t["entries"])
    for lk in lookups:
        r = build_lookup_entries(lk["rows"], lk["name"], lk["fetched_at"], cfg.intel_max_age_days, cfg.intel_min_weight,
                                 egress, label=lk.get("label"))
        sources.append(source(f"lookup:{lk['name']}", lk.get("label") or f"lookup {lk['name']}", "ok", len(r["entries"]),
                              r["rejected"], r["weight_unreadable"], r["time_unreadable"], at=lk["fetched_at"],
                              rows=r["rows"]))
        entries.extend(r["entries"])
    return {"sources": sources, "entries": entries, "rules": ignore_rules(cfg.intel_ignore),
            "table": builtin_info if on else None}


def intel_on(prep: dict) -> bool:
    """Whether any intel source is on (else the run's intel is "off")."""
    return any(s["status"] != "off" for s in prep["sources"])


def window_addresses(aggs, contacts: dict | None) -> set:
    """A (spec 3.5.2) as the guard counts it: the global canonical entities, analysed edge destinations and contact-row
    addresses."""
    from .canon import addr_is_global
    out = set()
    memo: dict = {}

    def add(s):
        c = memo.get(s, False)
        if c is False:
            c = memo[s] = canon_addr(s)
            if c is not None and addr_is_global(c):
                out.add(c)
    for a in aggs:
        add(a.entity)
        for e in a.edges:
            add(e.dst)
    for r in (contacts or {}).get("rows") or []:
        add(r["src"])
        add(r["dst"])
    return out


def run_intel(aggs, report: dict, prep: dict, cfg, *, contacts: dict | None = None, pop: dict | None = None,
              learned=(), contacts_note: dict | None = None) -> dict:
    """Guard the ranges and match the run (after detect, before analyse_all): `prep` from intel_sources, `contacts` from
    contacts_from_flows (None: files without flows; `contacts_note` then gives its {status, reason}), `pop` the baseline
    popularity snapshot of the run's edge destinations and contact-row addresses (intel_popularity, taken before detect),
    `learned` the session ids detect learned. Returns `built` for attach_intel: {sessions, intel (report["intel"])}."""
    from .guard import guard_ranges
    entries = prep["entries"]
    exact = [e for e in entries if e["kind"] == "exact"]
    ranges = [e for e in entries if e["kind"] == "range"]
    g = guard_ranges(ranges, window_addresses(aggs, contacts), {e["entry"] for e in exact})
    kept = set(id(e) for e in g.pop("kept"))
    use = [e for e in entries if e["kind"] == "exact" or id(e) in kept]
    flagged = [x["session_id"] for x in report.get("anomalies") or []]
    res = match_run(aggs, use, prep["rules"], cfg, contacts=contacts, pop=pop, flagged=flagged, learned=learned)
    run = res["run"]
    sources = [dict(s) for s in prep["sources"]]
    by_source: dict[str, set] = {}
    for addr, idx in run["listed"].items():
        for i in idx:
            r = run["refs"][i]
            by_source.setdefault(r["source"] if r["source"] != "lookup" else f"lookup:{r['label']}", set()).add(addr)
    for s in sources:
        key = s["key"] if s["key"] in ("builtin", "typed") else f"lookup:{s['label']}"
        s["listed"] = len(by_source.get(key, ()))
    if contacts is not None:
        c = {k: contacts[k] for k in ("status", "reason", "rows", "truncated", "searched", "not_searched", "scope")}
    else:
        c = {"status": "none", "reason": None, "rows": [], "truncated": [], "searched": [], "not_searched": {},
             "scope": None, **(contacts_note or {})}
    intel = {"v": 1, "sources": sources, "table": prep["table"], "contacts": c, "guard": g, "refs": run["refs"],
             "listed": run["listed"], "listed_more": run["listed_more"], "common": run["common"], "hits": run["hits"],
             "hits_more": run["hits_more"], "missed": [], "not_looked_up": {}, "counts": run["counts"],
             "learned_with_listed": run["learned_with_listed"], "session_counts": run["session_counts"]}
    return {"sessions": res["sessions"], "intel": intel}


def attach_intel(report: dict, built: dict) -> dict:
    """Set anomaly["intel"] = {matches (at most 16), more} on each anomaly with a match (beacon and upload from its
    features), results[]["intel"] = {o, t, s, n} when non-zero (a report with results) and report["intel"]. Never touches
    annotations, signals or detection."""
    import copy
    for a in report.get("anomalies") or []:
        ms = built["sessions"].get(a["session_id"])
        if not ms:
            continue
        f = a.get("features") or {}
        # the features keep addresses as logged, the matches are canonical (spec 3.2.2)
        beacon = {c for c in map(canon_addr, f.get("external_beacon_dsts") or []) if c is not None}
        upload = {c for c in map(canon_addr, f.get("upload_dsts") or []) if c is not None}
        out = []
        for m in ms[:MAX_MATCHES]:
            m = copy.deepcopy(m)
            m["beacon"] = m["role"] == "contacted" and m["address"] in beacon
            m["upload"] = m["role"] == "contacted" and m["address"] in upload
            out.append(m)
        a["intel"] = {"matches": out, "more": max(0, len(ms) - MAX_MATCHES)}
    for r in report.get("results") or []:  # the browser's run.results (spec 3.3); the CLI report has none
        c = session_counts(built["sessions"].get(r["session_id"]) or [])
        if c:
            r["intel"] = c
        else:
            r.pop("intel", None)
    report["intel"] = built["intel"]
    return report
