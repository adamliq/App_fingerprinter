"""Probe sessions for the fingerprint v2 signals and features (fixtures F1-F12 and the edge cases).

Each fixture is a list of flows (t_offset, dst, service, blocked, sent, rcvd) from one source IP,
turned into a session aggregate by the real aggregator. The probe host 10.10.1.30 has history in
the synthetic demo baseline; probes start at T0. Used by test_signals_v2.py (expected values on
the days=6 demo) and test_js_parity.py (both engines on the days=5 parity state).
"""
from __future__ import annotations

from dataclasses import replace

from fortiprint.aggregate import SessionAgg, aggregate
from fortiprint.config import Config, NetClassifier
from fortiprint.parser import PROTO_NAMES, Flow
from fortiprint.sessionize import Session

PROBE_HOST = "10.10.1.30"
T0 = 1796983200.0  # 2026-12-11 10:00:00 UTC
_PROTO = {name: num for num, name in PROTO_NAMES.items()}


def _flow(src: str, ts: float, dst: str, service: str, blocked: bool, sent: int, rcvd: int) -> Flow:
    if "/" in service:
        port, proto = service.split("/", 1)
        port, proto = int(port), _PROTO[proto]
    else:
        port, proto = 0, _PROTO[service]
    return Flow(ts=ts, srcip=src, dstip=dst, dstport=port, proto=proto,
                action="deny" if blocked else "accept", sentbyte=sent, rcvdbyte=rcvd)


def mk_agg(entity: str, start: float, flows_spec, cfg: Config) -> SessionAgg:
    """A session aggregate of flows_spec: [(t_offset, dst, service, blocked, sent, rcvd)], from start."""
    flows = [_flow(entity, start + dt, dst, svc, bl, s, r)
             for dt, dst, svc, bl, s, r in sorted(flows_spec, key=lambda x: x[0])]
    return aggregate(Session(entity, flows[0].ts, flows), cfg, NetClassifier(cfg.internal_nets))


def _f1(service: str = "445/tcp", all_blocked: bool = False):
    """250 sequential destinations 10.20.0.1-250 every 0.5 s; i % 5 != 0 blocked (80 %)."""
    return [(i * 0.5, f"10.20.{i // 250}.{i % 250 + 1}", service, all_blocked or i % 5 != 0, 60,
             0 if all_blocked or i % 5 else 300) for i in range(250)]


_F7 = [(i * 7.0, f"10.30.9.{(i // 6) + 10}", ["21/tcp", "22/tcp", "23/tcp", "25/tcp", "110/tcp", "143/tcp"][i % 6],
        False, 100, 200) for i in range(72)]

# name -> (source IP, flows, config overrides)
FIXTURES = {
    "F1": (PROBE_HOST, _f1(), {}),
    "F2": (PROBE_HOST, _f1(all_blocked=True), {}),
    "F3": (PROBE_HOST, _f1("8080/tcp"), {}),
    "F4": (PROBE_HOST, [(i * 30.0, "198.51.100.7", "8443/tcp", True, 60, 0) for i in range(8)], {}),
    "F5": ("10.10.9.99", [(i * 20.0 + (7 * i) % 11, ["10.10.0.10", "52.96.1.10", "142.250.70.20"][i % 3],
                           ["53/udp", "443/tcp", "443/tcp"][i % 3], False, 900, 4000) for i in range(12)], {}),
    "F6": (PROBE_HOST, [(i * 0.5, f"10.20.0.{i + 1}", "445/tcp", True, 60, 0) for i in range(20)]
           + [(30 + i * 0.5, f"10.20.0.{i + 1}", "3389/tcp", True, 60, 0) for i in range(20)], {}),
    "F7": (PROBE_HOST, _F7, {}),
    "F7b": (PROBE_HOST, [(t, d, sv, True, 100, 0) for t, d, sv, _, _, _ in _F7], {}),
    "F8": (PROBE_HOST, [(i * 20.0, "10.10.0.77", "3389/tcp", False, 3000, 9000) for i in range(25)]
           + [(5 + i * 3.0, f"10.10.0.{90 + i}", "5985/tcp", True, 60, 0) for i in range(6)], {}),
    "F9": (PROBE_HOST, _f1(), {"window": 0.0}),
    "F10": (PROBE_HOST, [(i * 60.0, "203.0.113.50", "8443/tcp", False, 2000, 6000) for i in range(8)], {}),
    "F11": (PROBE_HOST, [(i * 40.0 + k * 20.0, f"10.10.0.{101 + i}", "445/tcp", False, 5000, 20000)
                         for i in range(6) for k in range(2)], {}),
    "F12": (PROBE_HOST, [(i * 30.0 + (17 * i) % 23, ["10.10.0.10", "10.10.0.20"][i % 2], ["53/udp", "445/tcp"][i % 2],
                          False, 900, 4000) for i in range(16)], {}),
    # ICMP and a portless protocol (GRE) next to one tcp service on one destination (a vertical scan at 3 services)
    "portless": (PROBE_HOST, [(i * 2.0, "10.10.0.20", ["icmp", "0/gre", "445/tcp"][i % 3], False, 100, 100)
                              for i in range(9)], {"vscan_ports": 3}),
    # three external destinations that sent nothing back, one of them 150,000,000 bytes
    "zero_rcvd": (PROBE_HOST, [(0.0, "203.0.113.70", "443/tcp", False, 150_000_000, 0),
                               (10.0, "203.0.113.71", "443/tcp", False, 2000, 0),
                               (20.0, "203.0.113.72", "8443/tcp", False, 3000, 0),
                               (30.0, "10.10.0.10", "53/udp", False, 80, 200),
                               (40.0, "10.10.0.10", "53/udp", False, 80, 200)], {}),
    # a source outside the internal ranges, fingerprinted with sources "all"
    "external_source": ("203.0.113.9", [(i * 15.0, "10.10.0.10", "53/udp", False, 80, 200) for i in range(6)],
                        {"sources": "all"}),
    # network and broadcast addresses (not among .1-.254) and an internal IPv6 subnet
    "subnet_edges": (PROBE_HOST, [(0.0, "10.20.0.0", "445/tcp", True, 60, 0), (1.0, "10.20.0.255", "445/tcp", True, 60, 0),
                                  (2.0, "10.20.0.1", "445/tcp", True, 60, 0), (3.0, "fd00::1", "445/tcp", True, 60, 0),
                                  (4.0, "fd00::2", "445/tcp", True, 60, 0), (5.0, "10.10.0.10", "53/udp", False, 80, 200)], {}),
    # blocked WinRM attempts to 6 internal hosts (2 each) next to 10 permitted DNS flows: 12/22 blocked
    "blocked_admin_ratio": (PROBE_HOST, [(i * 3.0 + k, f"10.10.0.{90 + i}", "5985/tcp", True, 60, 0)
                                         for i in range(6) for k in range(2)]
                            + [(40 + i * 13.0 + (7 * i) % 5, "10.10.0.10", "53/udp", False, 80, 200) for i in range(10)], {}),
    # 25 permitted LDAP flows to a known pair and 22 Kerberos flows to a known peer on a new service
    "auth_known_pair": (PROBE_HOST, [(i * 20.0 + (7 * i) % 11, "10.10.0.10", "389/tcp", False, 900, 4000) for i in range(25)]
                        + [(5 + i * 20.0 + (5 * i) % 13, "10.10.0.30", "88/tcp", False, 900, 4000) for i in range(22)], {}),
    # F7 followed by a sweep of 20 hosts on 445/tcp: no broad discovery next to a sweep
    "broad_and_sweep": (PROBE_HOST, _F7 + [(600 + i * 0.5, f"10.20.0.{i + 1}", "445/tcp", True, 60, 0) for i in range(20)], {}),
    # an edge with 2 flows (no timing) and one with 6 flows in the same second (mean interval 0)
    "short_edges": (PROBE_HOST, [(0.0, "10.10.0.10", "53/udp", False, 80, 200), (20.0, "10.10.0.10", "53/udp", False, 80, 200)]
                    + [(5.0, "10.10.0.20", "445/tcp", False, 500, 900)] * 6, {}),
    # ports 53 (udp and tcp), 54 and 55 on one destination: 3 distinct port numbers, all consecutive
    "seq_ports": (PROBE_HOST, [(float(i), "10.10.0.10", svc, False, 80, 200)
                               for i, svc in enumerate(["53/udp", "53/tcp", "54/tcp", "55/tcp"])], {}),
    # 8 flows in pairs 1 s apart, the pairs 9, 29 and 49 s apart: 7 intervals, mean 13 s, cv 1.346
    "irregular_edge": (PROBE_HOST, [(t, "10.10.0.10", "53/udp", False, 80, 200) for t in (0, 1, 10, 11, 40, 41, 90, 91)], {}),
    # blocked flows that carried no bytes: the byte shares have no total to divide by
    "zero_bytes": (PROBE_HOST, [(i * 2.0, "10.10.0.20", "445/tcp", True, 0, 0) for i in range(3)], {}),
    # the Connections table order: 80 one-flow blocked probes, a large upload, a timed permitted and a timed blocked
    # edge, three permitted edges with the same bytes (ties by destination, then service, which here is not the
    # service-then-destination order) and a blocked 3-flow edge
    "table_order": (PROBE_HOST, [(i * 0.5, f"10.20.0.{i + 1}", "445/tcp", True, 60, 0) for i in range(80)]
                    + [(50.0, "203.0.113.9", "443/tcp", False, 760_000_000, 9000)]
                    + [(60.0 + 30 * k, "10.10.0.10", "53/udp", False, 80, 200) for k in range(6)]
                    + [(61.0 + 30 * k, "198.51.100.7", "8443/tcp", True, 60, 0) for k in range(7)]
                    + [(70.0, "10.10.0.21", "139/tcp", False, 500, 900), (71.0, "10.10.0.20", "445/tcp", False, 500, 900),
                       (72.0, "10.10.0.20", "139/tcp", False, 500, 900)]
                    + [(80.0 + k, "10.20.1.1", "3389/tcp", True, 60, 0) for k in range(3)], {}),
    # R11: a sweep of 20 hosts on 3389/tcp with exactly one permitted flow per host, the last 10 also with one blocked
    # retry: a scan's single permitted probe of a host is no admin-port use, so this stays scanning, not lateral fan-out
    "scan_one_rdp": (PROBE_HOST, [(i * 0.5, f"10.20.0.{i + 1}", "3389/tcp", False, 60, 40) for i in range(20)]
                     + [(30 + i * 0.5, f"10.20.0.{i + 1}", "3389/tcp", True, 60, 0) for i in range(10, 20)], {}),
}


def fixture_cfg(name: str, cfg: Config | None = None) -> Config:
    return replace(cfg or Config(), **FIXTURES[name][2])


def fixture_agg(name: str, cfg: Config | None = None) -> SessionAgg:
    entity, flows, _ = FIXTURES[name]
    return mk_agg(entity, T0, flows, fixture_cfg(name, cfg))
