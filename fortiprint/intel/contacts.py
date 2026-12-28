"""Contacts over every parsed flow (spec 3.4, 3.4.2): the rows of a load whose destination is listed and whose source is
selected (outbound), or whose source is listed (inbound). splunk_app/src/engine/intel.js contactsFromFlows is the same.

Outbound rows are grouped by (src, dst, service), inbound rows by (src, dst) with service the one service or
"{n} services". x is 0 when the listed side matches an exact entry, 1 when only a range. Classes and caps: 0 outbound
exact 20,000; 1 inbound exact 5,000; 2 outbound range-only 5,000; 3 inbound range-only 2,000; rows sorted by class, then
flows descending, src, dst, service; a class with more rows than its cap is `truncated`.
"""
from __future__ import annotations

from ..config import NetClassifier
from .canon import canon_addr
from .match import Matcher

CAPS = (20000, 5000, 5000, 2000)


def _canon_memo():
    memo: dict = {}

    def canon(s):
        c = memo.get(s, False)
        if c is False:
            c = memo[s] = canon_addr(s)
        return c
    return canon


def contacts_from_flows(flows, entries: list[dict], cfg, hosts=None) -> dict:
    """{status "ok"|"partial", reason, rows, truncated [classes], searched [entry strings], not_searched {}, scope}.
    `flows`: parser Flows (every parsed flow, before sessionising); `entries`: the entries searched (exact and ranges);
    `hosts`: a load's source-IP filter (None: none)."""
    m = Matcher(entries)
    nets = NetClassifier(cfg.internal_nets)
    canon = _canon_memo()
    host_set = None if hosts is None else set(hosts)
    sel_memo: dict = {}

    def selected(src):
        r = sel_memo.get(src)
        if r is None:
            r = sel_memo[src] = ((cfg.sources == "all" or nets.is_internal(src))
                                 and (host_set is None or src in host_set))
        return r

    def exact(refs):
        return 0 if any(entries[i]["kind"] == "exact" for i in refs) else 1

    out: dict[tuple, list] = {}
    inb: dict[tuple, list] = {}
    for f in flows:
        s, d = canon(f.srcip), canon(f.dstip)
        rd = m.refs(d) if d is not None else ()
        if rd and selected(f.srcip):
            k = (s if s is not None else f.srcip, d, f.service)
            g = out.get(k)
            if g is None:
                g = out[k] = [0, 0, 0, 0, f.ts, f.ts, exact(rd)]
            _acc(g, f)
        rs = m.refs(s) if s is not None else ()
        if rs and (host_set is None or f.dstip in host_set):
            k = (s, d if d is not None else f.dstip)
            g = inb.get(k)
            if g is None:
                g = inb[k] = [0, 0, 0, 0, f.ts, f.ts, exact(rs), set()]
            _acc(g, f)
            g[7].add(f.service)
    rows = []
    for (src, dst, svc), g in out.items():
        rows.append(_row(src, dst, "out", g, svc))
    for (src, dst), g in inb.items():
        services = g[7]
        rows.append(_row(src, dst, "in", g, next(iter(services)) if len(services) == 1 else f"{len(services)} services"))
    rows.sort(key=lambda r: (_cls(r), -r["flows"], r["src"], r["dst"], r["service"]))
    kept, n, truncated = [], [0, 0, 0, 0], []
    for r in rows:
        c = _cls(r)
        n[c] += 1
        if n[c] <= CAPS[c]:
            kept.append(r)
        elif c not in truncated:
            truncated.append(c)
    return {"status": "partial" if truncated else "ok", "reason": "truncated" if truncated else None, "rows": kept,
            "truncated": truncated, "searched": sorted({e["entry"] for e in entries}), "not_searched": {},
            "scope": {"sources": cfg.sources, "hosts": None if hosts is None else sorted(host_set)}}


def _acc(g, f):
    g[0] += 1
    g[1] += 1 if f.blocked else 0
    g[2] += f.sentbyte
    g[3] += f.rcvdbyte
    g[4] = min(g[4], f.ts)
    g[5] = max(g[5], f.ts)


def _row(src, dst, d, g, service) -> dict:
    return {"src": src, "dst": dst, "dir": d, "x": g[6], "service": service, "flows": g[0], "blocked": g[1],
            "sent": g[2], "rcvd": g[3], "first": g[4], "last": g[5]}


def _cls(r) -> int:
    return r["x"] * 2 + (0 if r["dir"] == "out" else 1)
