"""Threat intelligence: the built-in indicator table and the shared address rules.

The built-in table is compiled from the vendored CISA Sigma rule 261455 r1 v1 (rules/sigma/cisa/261455/, TLP:CLEAR):
its 209 IP indicators, all low confidence, with frozen ids ``c261455:87`` ... ``c261455:295``. The engine imports
``table`` (which reads ``compiled/c261455.py``) and never the compiler; ``compile`` needs PyYAML (the ``dev`` extra)
and runs in development only: ``python -m fortiprint.intel compile | check | list``. The browser app carries the same
table, text-encoded, in ``splunk_app/src/engine/generated/intel_c261455.json``. Listed addresses are matched against
traffic and never contacted; nothing is fetched. See NOTICE for the attribution.
"""
from __future__ import annotations

PREFIX = "c261455"
LABEL = "CISA ARTEX"

# Addresses no public list may list (fixed, the same in both engines; never ipaddress's is_global, whose answer
# changes between Python versions). Documentation ranges count as global, so tests can use them.
NON_GLOBAL = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
              "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
