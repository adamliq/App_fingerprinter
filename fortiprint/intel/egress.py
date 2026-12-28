"""Shared anycast / VPN egress ranges.

A listed address inside one of these is used by many unrelated clients (Cloudflare's proxy and
WARP egress), so a match on it is shown and counted, and never scores: a contact with it says
nothing about the host. The compiler sets the built-in table's ``shared_egress`` flags from this
list, ``python -m fortiprint.intel check`` fails when the compiled table disagrees with it, and
typed and lookup entries inside these ranges are marked shared the same way. The browser reads
the same list from the compiled table's ``egress`` field, so it has one source.

104.16.0.0/12 is the AS13335 aggregate (the published proxy ranges 104.16.0.0/13 and
104.24.0.0/14 plus the WARP egress 104.28.0.0/16).
"""
from __future__ import annotations

import ipaddress

EGRESS = ("104.16.0.0/12", "172.64.0.0/13", "162.158.0.0/15", "141.101.64.0/18",
          "2606:4700::/32", "2a06:98c0::/29", "2a09:bac0::/29")

_NETS = tuple(ipaddress.ip_network(x) for x in EGRESS)


def is_shared(ip: str) -> bool:
    """Whether an address lies inside one of the shared egress ranges."""
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in _NETS)
