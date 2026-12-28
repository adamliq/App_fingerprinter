"""Intel entries (spec 3.2.1, 3.2.4): the typed list, the ignore list and lookup or CSV rows as entries both engines share
(splunk_app/src/engine/intel.js gives the same JSON). An entry is
``{source, label, key, entry, v, kind "exact"|"range", weight, confidence, shared, description}``; the built-in entries
come from ``table.builtin_entries()``. A full-length prefix (/32, /128) is an exact entry. ``shared`` (typed and lookup
exact entries) is true inside a shared egress range (egress.py, passed in as data so the browser can pass the table's
copy). Rejected rows and entries are counted by reason, in REJECT_ORDER.
"""
from __future__ import annotations

import ipaddress
import re

from .canon import (FULL, MAX_DASH_CIDRS, MIN_PREFIX, addr_text, dash_cidrs, is_non_global, net_text, parse_addr,
                    split_range)
from .egress import EGRESS

REJECT_ORDER = ("invalid", "mapped", "non_global", "too_broad", "too_many_cidrs", "disabled", "expired", "low_weight",
                "duplicate")
SPACE = " \t\n\r\f\v"
LIST_LIMIT = 500
LABEL_MAX = 60
REASON_MAX = 100
KEY_MAX = 128
DESCRIPTION_MAX = 256
TYPED_LABEL = "your list"
_WEIGHT_RE = re.compile(r"-?[0-9]{1,6}(?:\.0{1,6})?")
_TIME_RE = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,6})?")
_ID_RE = re.compile(r"c261455:[1-9][0-9]{0,5}")
_DAY_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# bidi, zero-width and other invisible format characters removed from untrusted text (as webprint's clean)
_STRIP = frozenset([0x00AD, 0x061C, 0x180E, 0x2028, 0x2029, 0xFEFF] + list(range(0x200B, 0x2010))
                   + list(range(0x202A, 0x202F)) + list(range(0x2060, 0x2065)) + list(range(0x2066, 0x206A)))


def clean(s, cap: int):
    """Untrusted text (a lookup's threat_key or description): ASCII whitespace as a space; C0, DEL, C1, surrogates,
    noncharacters, bidi and zero-width characters removed; spaces collapsed and trimmed; at most `cap` code points (cut to
    cap - 1 and an ellipsis). None when empty or not a string."""
    if not isinstance(s, str):
        return None
    out = []
    for ch in s:
        o = ord(ch)
        if ch in SPACE:
            out.append(" ")
        elif o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF or o in _STRIP:
            continue
        elif 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFE) == 0xFFFE:
            continue
        else:
            out.append(ch)
    t = re.sub(" +", " ", "".join(out)).strip(" ")
    if not t:
        return None
    if len(t) > cap:
        t = t[:cap - 1].rstrip(" ") + "\u2026"
    return t


def _in_egress(addr: str, egress) -> bool:
    a = ipaddress.ip_address(addr)
    return any(a.version == n.version and a in n for n in (ipaddress.ip_network(x) for x in egress))


def classify(text, dash: bool = False):
    """(reason, forms) for one entry text: reason None and forms [(kind, entry, v)] when usable, else a rejection reason
    of REJECT_ORDER and no forms. `dash`: a range a-b is allowed (lookup rows), as at most 64 CIDRs."""
    if not isinstance(text, str):
        return "invalid", []
    if "/" in text:
        r = split_range(text)
        if r is None:
            return "invalid", []
        a, p = r
        if a.version == 6 and a.ipv4_mapped is not None:
            return "mapped", []
        n = ipaddress.ip_network(f"{a}/{p}", strict=False)
        if is_non_global(n):
            return "non_global", []
        if p == FULL[a.version]:
            return None, [("exact", addr_text(a), a.version)]
        if p < MIN_PREFIX[a.version]:
            return "too_broad", []
        return None, [("range", net_text(n), a.version)]
    if dash and "-" in text:
        lo, _, hi = text.partition("-")
        if any(x is not None and x.version == 6 and x.ipv4_mapped is not None for x in (parse_addr(lo), parse_addr(hi))):
            return "mapped", []
        nets = dash_cidrs(text)
        if nets is None:
            return "invalid", []
        if any(is_non_global(n) for n in nets):
            return "non_global", []
        if any(n.prefixlen < MIN_PREFIX[n.version] for n in nets):
            return "too_broad", []
        if len(nets) > MAX_DASH_CIDRS:
            return "too_many_cidrs", []
        return None, [("exact", addr_text(n.network_address), n.version) if n.prefixlen == FULL[n.version]
                      else ("range", net_text(n), n.version) for n in nets]
    a = parse_addr(text)
    if a is None:
        return "invalid", []
    if a.version == 6 and a.ipv4_mapped is not None:
        return "mapped", []
    if a.version == 4 and str(a) != text:
        return "invalid", []
    if is_non_global(ipaddress.ip_network(a)):
        return "non_global", []
    return None, [("exact", addr_text(a), a.version)]


def _is_whole(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and v not in (float("inf"), float("-inf")) \
        and v == int(v)


def _given(v) -> bool:
    return v is not None and v != ""


def intel_list_problem(e) -> str:
    """Why a stored intel_list entry {entry, label, weight} is not usable, or "" (the same texts as intel.js)."""
    if not isinstance(e, dict):
        return "not an object"
    entry = e.get("entry")
    if not isinstance(entry, str) or not entry.strip(SPACE):
        return "an address or CIDR range is required"
    t = entry.strip(SPACE)
    reason, _ = classify(t)
    kind = "range" if "/" in t else "address"
    if reason == "invalid":
        return f"not an address or CIDR range: {t}"
    if reason == "mapped":
        return f"{t} is an IPv4-mapped address: write the IPv4 address"
    if reason == "non_global":
        return f"{t} is a private or reserved {kind}: public lists never list it"
    if reason == "too_broad":
        return f"{t} is too broad: a range must be at least /16 (IPv4) or /32 (IPv6)"
    label = e.get("label")
    if _given(label) and not isinstance(label, str):
        return "a label must be text"
    if isinstance(label, str) and len(label.strip(SPACE)) > LABEL_MAX:
        return f"a label can be at most {LABEL_MAX} characters"
    w = e.get("weight")
    if _given(w) and not (_is_whole(w) and 0 <= w <= 100):
        return "weight must be a whole number from 0 to 100"
    return ""


def ignore_problem(e) -> str:
    """Why a stored intel_ignore entry {entry, reason, expires} is not usable, or "" (the same texts as intel.js)."""
    if not isinstance(e, dict):
        return "not an object"
    entry = e.get("entry")
    if not isinstance(entry, str) or not entry.strip(SPACE):
        return "an address, CIDR range or built-in id is required"
    if ignore_target(entry) is None:
        return f"not an address, CIDR range or built-in id: {entry.strip(SPACE)}"
    reason = e.get("reason")
    if not isinstance(reason, str) or not reason.strip(SPACE):
        return "a reason is required"
    if len(reason.strip(SPACE)) > REASON_MAX:
        return f"a reason can be at most {REASON_MAX} characters"
    x = e.get("expires")
    if _given(x) and not is_day(x):
        return "expiry must be YYYY-MM-DD"
    return ""


def is_day(s) -> bool:
    """"YYYY-MM-DD" naming a real calendar day."""
    import datetime
    if not isinstance(s, str) or not _DAY_RE.fullmatch(s):
        return False
    try:
        datetime.date.fromisoformat(s)
        return True
    except ValueError:
        return False


def ignore_target(entry):
    """An ignore entry's target: ("id", "c261455:N") or ("net", ip_network) for an address or a CIDR of any prefix (host
    bits masked; an IPv4-mapped address as its IPv4 address); None when it is neither."""
    if not isinstance(entry, str):
        return None
    t = entry.strip(SPACE)
    if _ID_RE.fullmatch(t):
        return ("id", t)
    if "/" in t:
        r = split_range(t)
        if r is None:
            return None
        a, p = r
        if a.version == 6 and a.ipv4_mapped is not None:
            return None
        return ("net", ipaddress.ip_network(f"{a}/{p}", strict=False))
    a = parse_addr(t)
    if a is None:
        return None
    a = a.ipv4_mapped if a.version == 6 and a.ipv4_mapped is not None else a
    return ("net", ipaddress.ip_network(a))


def ignore_rules(intel_ignore) -> list[dict]:
    """The usable ignore entries, in list order: [{entry, reason, expires, target}] (invalid ones are left out; the
    config check names them)."""
    out = []
    for e in intel_ignore if isinstance(intel_ignore, list) else []:
        if ignore_problem(e):
            continue
        x = e.get("expires")
        out.append({"entry": e["entry"].strip(SPACE), "reason": e["reason"].strip(SPACE),
                    "expires": x if _given(x) else "", "target": ignore_target(e["entry"])})
    return out


def _counts(c: dict) -> dict:
    return {r: c[r] for r in REJECT_ORDER if c.get(r)}


def _entry(source, label, key, kind, entry, v, weight, description, egress) -> dict:
    return {"source": source, "label": label, "key": key, "entry": entry, "v": v, "kind": kind, "weight": weight,
            "confidence": "normal", "shared": kind == "exact" and _in_egress(entry, egress), "description": description}


def typed_entries(intel_list, min_weight: int = 1, egress=EGRESS) -> dict:
    """The typed list (cfg intel_list) as entries: {entries, rejected {reason: n}} (REJECT_ORDER). Label "your list" or
    "your list ({label})", key the label or the entry, confidence normal. An entry whose effective weight (its weight, else
    1) is below min_weight is rejected low_weight; the same entry and key twice is a duplicate."""
    entries, rejected, seen = [], {}, set()
    for e in intel_list if isinstance(intel_list, list) else []:
        problem = intel_list_problem(e)
        if problem:
            reason = classify(e["entry"].strip(SPACE))[0] if isinstance(e, dict) and isinstance(e.get("entry"), str) \
                and e["entry"].strip(SPACE) else "invalid"
            rejected[reason or "invalid"] = rejected.get(reason or "invalid", 0) + 1
            continue
        t = e["entry"].strip(SPACE)
        _, forms = classify(t)
        label = e.get("label").strip(SPACE) if isinstance(e.get("label"), str) else ""
        w = int(e["weight"]) if _given(e.get("weight")) else None
        if (w if w is not None else 1) < min_weight:
            rejected["low_weight"] = rejected.get("low_weight", 0) + 1
            continue
        kind, entry, v = forms[0]
        key = label or entry
        if (entry, key) in seen:
            rejected["duplicate"] = rejected.get("duplicate", 0) + 1
            continue
        seen.add((entry, key))
        entries.append(_entry("typed", f"{TYPED_LABEL} ({label})" if label else TYPED_LABEL, key, kind, entry, v, w, None,
                              egress))
    return {"entries": entries, "rejected": _counts(rejected)}


def _flag(v) -> bool:
    return isinstance(v, str) and v.strip(SPACE).lower() in ("1", "true")


def build_lookup_entries(rows, name: str, fetched_at: float, max_age_days: int = 0, min_weight: int = 1,
                         egress=EGRESS, label: str | None = None) -> dict:
    """Lookup or CLI CSV rows ({ip or fp_ip, threat_key, description, weight, time, disabled}; other columns ignored) as
    entries: {entries, rejected {reason: n}, weight_unreadable, time_unreadable, rows}. Label "lookup {name}" (the CLI
    passes a CSV file's name as `label`), key the
    cleaned threat_key (else the name), description cleaned, confidence normal. Rules of spec 3.2.4: weight text
    -?[0-9]{1,6}(.0{1,6})? clamped to 0-100, other text unreadable (effective 1); time [0-9]{1,12}(.[0-9]{1,6})? epoch
    seconds, else unreadable (passes the age check); disabled "1" or "true". Rejections in REJECT_ORDER."""
    entries, rejected, seen = [], {}, set()
    wu = tu = 0
    label = label or f"lookup {name}"
    rows = list(rows)
    for row in rows:
        row = row if isinstance(row, dict) else {}
        w_raw, t_raw = row.get("weight"), row.get("time")
        weight = None
        if _given(w_raw):
            ws = w_raw.strip(SPACE) if isinstance(w_raw, str) else None
            if ws is not None and _WEIGHT_RE.fullmatch(ws):
                weight = max(0, min(100, int(ws.split(".")[0])))
            else:
                wu += 1
        t = None
        if _given(t_raw):
            ts = t_raw.strip(SPACE) if isinstance(t_raw, str) else None
            if ts is not None and _TIME_RE.fullmatch(ts):
                t = float(ts)
            else:
                tu += 1
        ip = row.get("fp_ip", row.get("ip"))
        reason, forms = classify(ip, dash=True)
        if reason is None and _flag(row.get("disabled")):
            reason = "disabled"
        if reason is None and max_age_days > 0 and t is not None and t < fetched_at - max_age_days * 86400:
            reason = "expired"
        if reason is None and (weight if weight is not None else 1) < min_weight:
            reason = "low_weight"
        if reason is None:
            key = clean(row.get("threat_key"), KEY_MAX) or name
            desc = clean(row.get("description"), DESCRIPTION_MAX)
            new = [(k, e, v) for k, e, v in forms if (e, key) not in seen]
            if not new:
                reason = "duplicate"
            for kind, entry, v in new:
                seen.add((entry, key))
                entries.append(_entry("lookup", label, key, kind, entry, v, weight, desc, egress))
        if reason is not None:
            rejected[reason] = rejected.get(reason, 0) + 1
    return {"entries": entries, "rejected": _counts(rejected), "weight_unreadable": wu, "time_unreadable": tu,
            "rows": len(rows)}
