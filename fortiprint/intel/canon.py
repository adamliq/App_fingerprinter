"""Canonical addresses and ranges (spec 3.2.2, 3.2.3), the same rules and outputs as splunk_app/src/engine/intel.js.

``canon_addr`` is the only way an address read from traffic, a lookup row or a typed entry becomes matchable: an IPv4
address in dotted decimal with no leading zero, an IPv6 address lower-case and compressed (RFC 5952), an IPv4-mapped IPv6
address as its IPv4 address. Anything else (surrounding whitespace, a zone id, brackets, a port, a prefix) is None and is
counted ``not_canonical``. The non-global table is fixed (``NON_GLOBAL``), never ``ipaddress``'s ``is_global``, whose
answer differs between Python versions; documentation ranges count as global, so tests can use them.
"""
from __future__ import annotations

import ipaddress
import re

from . import NON_GLOBAL

# the characters an address may hold at all: no whitespace, zone id, bracket, slash or anything non-ASCII
_ADDR_CHARS = re.compile(r"[0-9A-Fa-f.:]+")
_PREFIX = re.compile(r"0|[1-9][0-9]{0,2}")
# the shortest range each version may list (3.2.3): /16 for IPv4, /32 for IPv6
MIN_PREFIX = {4: 16, 6: 32}
FULL = {4: 32, 6: 128}
MAX_DASH_CIDRS = 64

_NON_GLOBAL = tuple(ipaddress.ip_network(n) for n in NON_GLOBAL)


def _compress(hextets: list[int]) -> str:
    """RFC 5952 compression, as compressV6 in net.js: the longest run (more than one) of zero groups becomes "::", the
    first one on a tie."""
    best = best_len = 0
    cur = cur_len = 0
    for i, h in enumerate(hextets):
        if h == 0:
            if cur_len == 0:
                cur = i
            cur_len += 1
            if cur_len > best_len:
                best, best_len = cur, cur_len
        else:
            cur_len = 0
    hx = [f"{h:x}" for h in hextets]
    if best_len > 1:
        return ":".join(hx[:best]) + "::" + ":".join(hx[best + best_len:])
    return ":".join(hx)


def parse_addr(s):
    """The ipaddress object of a string that may be an address at all (only hex digits, dots and colons), else None.
    Leading zeros in IPv4 are refused (ipaddress refuses them since 3.9.5, as net.js parseV4 does)."""
    if not isinstance(s, str) or not _ADDR_CHARS.fullmatch(s):
        return None
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def addr_text(a) -> str:
    """An ipaddress object as canon_addr writes it (an IPv4-mapped IPv6 address as its IPv4 address)."""
    if a.version == 6:
        if a.ipv4_mapped is not None:
            return str(a.ipv4_mapped)
        n = int(a)
        return _compress([(n >> (16 * (7 - i))) & 0xFFFF for i in range(8)])
    return str(a)


def canon_addr(s):
    """The canonical form of an address, or None (spec 3.2.2)."""
    a = parse_addr(s)
    return None if a is None else addr_text(a)


def is_mapped(s) -> bool:
    """Whether a string is an IPv4-mapped IPv6 address (::ffff:a.b.c.d in any spelling)."""
    a = parse_addr(s)
    return a is not None and a.version == 6 and a.ipv4_mapped is not None


def _net(addr, plen: int):
    return ipaddress.ip_network(f"{addr}/{plen}", strict=False)


def net_text(n) -> str:
    """A network as canon_range writes it: the canonical network address, "/", the prefix length."""
    return f"{addr_text(n.network_address)}/{n.prefixlen}"


def split_range(s):
    """A range string's (ipaddress address, prefix length) with the prefix as canon_range reads it (ASCII digits, no sign,
    no leading zero, at most the full length), or None. Host bits are not checked here."""
    if not isinstance(s, str) or s.count("/") != 1:
        return None
    addr, plen = s.split("/")
    a = parse_addr(addr)
    if a is None or not _PREFIX.fullmatch(plen):
        return None
    p = int(plen)
    return (a, p) if p <= FULL[a.version] else None


def is_non_global(n) -> bool:
    """Whether a network (or an address as its full-length network) overlaps the non-global table (3.2.3)."""
    if not isinstance(n, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        n = ipaddress.ip_network(n)
    return any(n.version == g.version and n.overlaps(g) for g in _NON_GLOBAL)


def addr_is_global(addr: str) -> bool:
    """Whether a canonical address lies outside the non-global table."""
    a = ipaddress.ip_address(addr)
    return not any(a.version == g.version and a in g for g in _NON_GLOBAL)


def canon_range(s):
    """canon_addr(address part) + "/" + the prefix length, host bits masked, within the 3.2.3 limits (at least /16 for
    IPv4, /32 for IPv6; a full-length prefix is allowed), else None. An IPv4-mapped address part is None: a range is
    written in its own version."""
    r = split_range(s)
    if r is None:
        return None
    a, p = r
    if a.version == 6 and a.ipv4_mapped is not None:
        return None
    if p < MIN_PREFIX[a.version]:
        return None
    return net_text(_net(a, p))


def dash_cidrs(s):
    """A dash range "a-b" (both canonical addresses of one version, a <= b) as its CIDRs ([ip_network]), or None when it
    is not one. The caller checks the count (at most MAX_DASH_CIDRS) and each CIDR's limits."""
    if not isinstance(s, str) or s.count("-") != 1:
        return None
    lo, hi = s.split("-")
    a, b = parse_addr(lo), parse_addr(hi)
    if a is None or b is None or a.version != b.version or addr_text(a) != lo or addr_text(b) != hi or int(a) > int(b):
        return None
    if a.version == 6 and (a.ipv4_mapped is not None or b.ipv4_mapped is not None):
        return None
    return list(ipaddress.summarize_address_range(a, b))
