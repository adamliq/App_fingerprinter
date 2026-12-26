"""Fingerprint v2: signals, features, profile subnet index and connection tables.

Probe sessions (tests/signal_fixtures.py) are fingerprinted against the days=6 demo profiles;
the probe host 10.10.1.30 has history there. Expected values are the implementation spec's
fixture table (F1-F11, F7b) and its edge cases.
"""
import json

import pytest

from fortiprint.baseline import ProfileStore
from fortiprint.config import AUTH_SERVICES, Config, subnet_of
from fortiprint.engine import detect
from fortiprint.fingerprint import fingerprint_agg
from fortiprint.graph import edge_sequence, edge_table
from signal_fixtures import FIXTURES, T0, fixture_agg, fixture_cfg, mk_agg

F1_SIGNALS = [
    ("machine_speed_fanout", 3, "Machine-speed internal fan-out: 21 distinct internal peers within 10s"),
    ("horizontal_sweep", 3, "Horizontal sweep: 250 hosts on 445/tcp"),
    ("novel_internal_peer", 2, "Novel internal peers: 50 (10.20.0.1, 10.20.0.101, 10.20.0.106, 10.20.0.11 (+46 more))"),
    ("novel_internal_subnet", 2, "First contact with internal subnets: 10.20.0.0/24"),
]
F7_BROAD = ("broad_discovery", 3, "Broad discovery: 12 internal hosts each contacted on 5 or more services "
                                  "(72 host/service pairs, 6 services)")
EMPTY_SPLIT = {"flows": 0, "peers": 0, "blocked": 0, "sent": 0, "rcvd": 0, "sent_rcvd_ratio": None, "zero_rcvd_edges": 0}

EXPECTED = {
    "F1": (F1_SIGNALS, {
        "deny_ratio": 0.8, "blocked_flows": 200, "fully_blocked_edges": 200, "seq_dst_share": 1.0, "first_contact_ties": 0,
        "distinct_pairs": 250, "record_rate_window_per_min": 16.667,
        "after_block": {"first_block_s": 0.5, "new_services_after": 0, "first_change_s": None},
        "subnet_coverage": [{"subnet": "10.20.0.0/24", "dsts": 250, "of_254": 0.984, "known": 0, "known_targeted": 0,
                             "of_known": None, "unknown_targeted": 250}],
        "edge_timing": [], "max_tcp_ports_per_dst": 1, "max_udp_ports_per_dst": 0,
        "record_rate_span_per_min": 120.482, "max_dsts_per_service": 250, "top_service_flow_share": 1.0,
        "top_dst_byte_share": 0.012}),
    "F2": (F1_SIGNALS[:2], {
        "deny_ratio": 1.0, "fully_blocked_edges": 250,
        "after_block": {"first_block_s": 0.0, "new_services_after": 0, "first_change_s": None}}),
    "F3": ([("machine_speed_fanout", 3, F1_SIGNALS[0][2]), ("horizontal_sweep", 3, "Horizontal sweep: 250 hosts on 8080/tcp"),
            ("novel_service", 2, "Novel services for this host: 8080/tcp"), F1_SIGNALS[2], F1_SIGNALS[3]], {}),
    "F4": ([("persistent_retry", 1, "Repeated blocked attempts: 198.51.100.7 8443/tcp: 8 blocked attempts every 30s "
                                    "(cv 0.00 over 7 intervals)")], {
        "retry_flows": 7, "regular_edges": 1, "regular_retry_edges": 1,
        "edge_timing": [{"dst": "198.51.100.7", "service": "8443/tcp", "n": 7, "every_s": 30.0, "cv": 0.0}],
        "seq_dst_share": None, "after_block": {"first_block_s": 0.0, "new_services_after": 0, "first_change_s": None}}),
    "F5": ([("new_host", 1, "Host has little or no history (0 prior sessions)")], {
        "after_block": None,
        "subnet_coverage": [{"subnet": "10.10.0.0/24", "dsts": 1, "of_254": 0.004, "known": 13, "known_targeted": 1,
                             "of_known": 0.077, "unknown_targeted": 0}]}),
    "F6": ([("machine_speed_fanout", 3, "Machine-speed internal fan-out: 20 distinct internal peers within 10s"),
            ("horizontal_sweep", 3, "Horizontal sweep: 20 hosts on 445/tcp, 20 hosts on 3389/tcp")], {
        "after_block": {"first_block_s": 0.0, "new_services_after": 1, "first_change_s": 30.0}}),
    "F7": ([("novel_service", 3, "Novel services for this host: 110/tcp, 143/tcp, 21/tcp, 22/tcp, 23/tcp (+1 more)"),
            F7_BROAD,
            ("novel_internal_peer", 2, "Novel internal peers: 12 (10.30.9.10, 10.30.9.11, 10.30.9.12, 10.30.9.13 (+8 more))"),
            ("novel_internal_subnet", 2, "First contact with internal subnets: 10.30.9.0/24")], {
        "novel_admin_services": [], "broad_hosts_count": 12, "max_tcp_ports_per_dst": 6,
        # distinct port numbers 21, 22, 23, 25, 110, 143: 2 of 5 consecutive pairs are sequential
        "seq_port_share": 0.4, "service_order": [["21/tcp", 0.0], ["22/tcp", 7.0], ["23/tcp", 14.0], ["25/tcp", 21.0],
                                                 ["110/tcp", 28.0], ["143/tcp", 35.0]],
        "max_dsts_per_service": 12, "record_rate_span_per_min": 8.692, "top_dst_flow_share": 0.083,
        "top_service_byte_share": 0.167}),
    "F7b": ([F7_BROAD], {
        "deny_ratio": 1.0, "fully_blocked_edges": 72,
        "after_block": {"first_block_s": 0.0, "new_services_after": 5, "first_change_s": 7.0}}),
    "F8": ([("novel_service", 3, "Novel services for this host: 3389/tcp"),
            ("periodic_beacon", 3, "Metronomic periodic connections: 10.10.0.77 3389/tcp every 20s (cv 0.00 over 24 intervals)"),
            ("auth_service_repeat", 2, "Repeated permitted connections to authentication ports: 10.10.0.77 3389/tcp x25"),
            ("novel_internal_peer", 1, "Novel internal peers: 1 (10.10.0.77)"),
            ("blocked_admin_fanout", 1, "Blocked admin-port attempts (WinRM ports) to 6 internal hosts")], {
        "novel_admin_services": ["3389/tcp"], "external_beacon_dsts": [], "max_auth_allowed_flows": 25,
        "subnet_coverage": [{"subnet": "10.10.0.0/24", "dsts": 7, "of_254": 0.028, "known": 13, "known_targeted": 0,
                             "of_known": 0.0, "unknown_targeted": 7}],
        "top_dst_flow_share": 0.806, "top_service_flow_share": 0.806, "top_dst_byte_share": 0.999, "max_dsts_per_service": 6}),
    "F9": (F1_SIGNALS, {"record_rate_window_per_min": None}),
    "F10": ([("periodic_beacon", 3, "Metronomic periodic connections: 203.0.113.50 8443/tcp every 60s (cv 0.00 over 7 intervals)"),
             ("novel_service", 2, "Novel services for this host: 8443/tcp"),
             ("rare_external_peer", 2, "External peers no host in the baseline has used: 203.0.113.50")], {
        "external_beacon_dsts": ["203.0.113.50"]}),
    "F11": ([("lateral_admin_fanout", 3, "Permitted admin-port fan-out (SMB ports) to 6 internal hosts"),
             ("novel_internal_peer", 2, "Novel internal peers: 6 (10.10.0.101, 10.10.0.102, 10.10.0.103, 10.10.0.104 (+2 more))")], {
        "seq_dst_share": 1.0}),
}

# every feature of a v2 fingerprint, in order
FEATURE_KEYS = [
    "flows", "flows_after_window", "distinct_peers", "internal_peers", "external_peers", "distinct_services",
    "blocked_flows", "deny_ratio", "mean_delta_s", "max_distinct_peers_per_burst", "bytes_sent", "bytes_rcvd",
    "duration_s", "top_services", "host_history_sessions",
    "record_rate_span_per_min", "record_rate_window_per_min", "max_tcp_ports_per_dst", "max_udp_ports_per_dst",
    "max_services_per_dst", "max_dsts_per_service", "distinct_pairs", "top_dst_flow_share", "top_service_flow_share",
    "top_dst_byte_share", "top_service_byte_share", "by_direction", "by_protocol", "retry_flows", "fully_blocked_edges",
    "regular_edges", "irregular_edges", "regular_retry_edges", "edge_timing", "seq_dst_share", "seq_port_share",
    "first_contact_ties", "service_order", "subnet_coverage", "after_block", "max_auth_allowed_flows",
    "broad_hosts_count", "novel_admin_services", "external_beacon_dsts",
]


@pytest.fixture(scope="module")
def profiles(demo6):
    return demo6.state.profiles


def fp_of(name, profiles, **over):
    cfg = fixture_cfg(name, Config(**over))
    return fingerprint_agg(fixture_agg(name, cfg), profiles, cfg)


@pytest.mark.parametrize("name", list(EXPECTED))
def test_fixture_signals_and_features(name, profiles):
    signals, features = EXPECTED[name]
    fp = fp_of(name, profiles)
    assert [(s.kind, s.severity, s.text) for s in fp.signals] == signals
    for k, v in features.items():
        assert fp.features[k] == v, k
    assert list(fp.features) == FEATURE_KEYS
    # the summary is unchanged by v2; the key signals are the texts above (new_host is not listed)
    key = " | ".join(t for k, _, t in signals if k != "new_host") or "None"
    assert fp.text.startswith(f"Key Signals: {key}. Session Summary: Host {fp.entity} active from 2026-12-11 10:00 UTC")


def test_signal_details_and_tags(profiles):
    f4 = {s.kind: s for s in fp_of("F4", profiles).signals}["persistent_retry"]
    assert f4.details == ["198.51.100.7 8443/tcp: 8 blocked attempts every 30s (cv 0.00 over 7 intervals)"]
    assert f4.tags == ["8443/tcp"]
    f7 = {s.kind: s for s in fp_of("F7", profiles).signals}["broad_discovery"]
    assert f7.details == f7.tags == ["110/tcp", "143/tcp", "21/tcp", "22/tcp", "23/tcp", "25/tcp"]
    f8 = {s.kind: s for s in fp_of("F8", profiles).signals}
    assert (f8["auth_service_repeat"].details, f8["auth_service_repeat"].tags) == (["10.10.0.77 3389/tcp x25"], ["3389/tcp"])
    assert (f8["blocked_admin_fanout"].details, f8["blocked_admin_fanout"].tags) == (["WinRM"], ["5985/tcp"])
    assert f8["periodic_beacon"].details == ["10.10.0.77 3389/tcp every 20s (cv 0.00 over 24 intervals)"]
    f11 = {s.kind: s for s in fp_of("F11", profiles).signals}["lateral_admin_fanout"]
    assert (f11.details, f11.tags) == (["SMB"], ["445/tcp"])
    # a persistent retry whose mean interval is 0 has no CV: the item gives no timing
    cfg = Config()
    agg = mk_agg("10.10.1.30", T0, [(0.0, "198.51.100.8", "8443/tcp", True, 60, 0)] * 6, cfg)
    retry = {s.kind: s for s in fingerprint_agg(agg, profiles, cfg).signals}["persistent_retry"]
    assert retry.text == "Repeated blocked attempts: 198.51.100.8 8443/tcp: 6 blocked attempts"


def test_no_stacking_on_broad_discovery_and_blocked_edges(profiles):
    """F7: the broad discovery's few permitted admin-port flows are no lateral fan-out; F7b: blocked admin
    attempts to broad destinations are no blocked fan-out, and every blocked edge is explained."""
    assert "lateral_admin_fanout" not in {s.kind for s in fp_of("F7", profiles).signals}
    kinds = {s.kind for s in fp_of("F7b", profiles).signals}
    assert not kinds & {"blocked_admin_fanout", "high_deny_ratio", "persistent_retry"}


def test_high_deny_ratio_explains_signalled_edges(profiles):
    """A blocked ratio left after the explained edges keeps the signal with the longer lead."""
    cfg = Config()
    flows = [(i * 0.5, f"10.20.0.{i + 1}", "445/tcp", True, 60, 0) for i in range(20)] \
        + [(60 + i * 3.0, "10.10.0.10", "8081/tcp", i % 2 == 0, 60, 0 if i % 2 == 0 else 90) for i in range(12)]
    fp = fingerprint_agg(mk_agg("10.10.1.30", T0, flows, cfg), profiles, cfg)
    hd = {s.kind: s for s in fp.signals}["high_deny_ratio"]
    assert hd.text == "High blocked-connection ratio on edges not explained by other signals: 6/12 (50%)"
    # the blocked flows of a persistent retry are explained: what is left is too few flows to judge
    retry = [(i * 30.0, "198.51.100.7", "8443/tcp", True, 60, 0) for i in range(8)] \
        + [(5 + i * 30.0, "10.10.0.10", "53/udp", False, 80, 200) for i in range(6)]
    fp = fingerprint_agg(mk_agg("10.10.1.30", T0, retry, cfg), profiles, cfg)
    assert [s.kind for s in fp.signals] == ["persistent_retry"]
    # without a sweep nothing is explained: today's text over all flows
    fp = fingerprint_agg(mk_agg("10.10.1.30", T0, flows[20:], cfg), profiles, cfg)
    assert {s.kind: s for s in fp.signals}["high_deny_ratio"].text == "High blocked-connection ratio: 6/12 (50%)"


def test_blocked_admin_attempts_are_explained(profiles):
    """Blocked admin-port edges behind a blocked_admin_fanout leave 0/10 blocked: no high_deny_ratio at 12/22."""
    fp = fp_of("blocked_admin_ratio", profiles)
    assert fp.features["deny_ratio"] == 0.545
    assert [s.kind for s in fp.signals] == ["blocked_admin_fanout"]


def test_auth_service_repeat_skips_known_pairs(profiles):
    """A pair in the host's profile (10.10.0.10 389/tcp) is no auth_service_repeat; a known peer on a new service is."""
    fp = fp_of("auth_known_pair", profiles)
    assert [(s.kind, s.details) for s in fp.signals] == [("auth_service_repeat", ["10.10.0.30 88/tcp x22"])]
    assert fp.features["max_auth_allowed_flows"] == 25


def test_broad_discovery_only_without_scans(profiles):
    """Next to a sweep, F7's hosts are no broad discovery (and so their permitted SSH/Telnet flows count as admin use)."""
    fp = fp_of("broad_and_sweep", profiles)
    kinds = [s.kind for s in fp.signals]
    assert "horizontal_sweep" in kinds and "broad_discovery" not in kinds
    assert fp.features["broad_hosts_count"] == 12
    assert {s.kind: s for s in fp.signals}["lateral_admin_fanout"].text == \
        "Permitted admin-port fan-out (SSH/Telnet ports) to 12 internal hosts"


def test_portless_services(profiles):
    """ICMP and GRE fill by_protocol icmp/other; the port fan-out ignores them, vertical_scan counts them."""
    fp = fp_of("portless", profiles)
    f = fp.features
    assert f["by_protocol"]["icmp"] == {**EMPTY_SPLIT, "flows": 3, "peers": 1, "sent": 300, "rcvd": 300, "sent_rcvd_ratio": 1.0}
    assert f["by_protocol"]["other"] == {**EMPTY_SPLIT, "flows": 3, "peers": 1, "sent": 300, "rcvd": 300, "sent_rcvd_ratio": 1.0}
    assert f["by_protocol"]["tcp"]["flows"] == 3 and f["by_protocol"]["udp"] == EMPTY_SPLIT
    assert (f["max_tcp_ports_per_dst"], f["max_udp_ports_per_dst"], f["max_services_per_dst"]) == (1, 0, 3)
    assert f["seq_port_share"] is None
    assert [s.text for s in fp.signals if s.kind == "vertical_scan"] == ["Vertical scan: 3 services (port/protocol) on 10.10.0.20"]


def test_seq_port_share_counts_port_numbers(profiles):
    """53/udp and 53/tcp are one port number: 53, 54, 55 are all consecutive (1.0, where counting services gives 0.667)."""
    f = fp_of("seq_ports", profiles).features
    assert f["seq_port_share"] == 1.0
    assert f["service_order"] == [["53/udp", 0.0], ["53/tcp", 1.0], ["54/tcp", 2.0], ["55/tcp", 3.0]]
    assert (f["max_services_per_dst"], f["max_tcp_ports_per_dst"], f["max_udp_ports_per_dst"]) == (4, 3, 1)


def test_irregular_edge(profiles):
    """An edge with enough intervals and a CV of at least 0.5 is irregular, not regular."""
    f = fp_of("irregular_edge", profiles).features
    assert (f["regular_edges"], f["irregular_edges"], f["regular_retry_edges"]) == (0, 1, 0)
    assert f["edge_timing"] == [{"dst": "10.10.0.10", "service": "53/udp", "n": 7, "every_s": 13.0, "cv": 1.346}]


def test_byte_shares_without_bytes(profiles):
    """With no bytes in the session the byte shares are None; the flow shares are still computed."""
    f = fp_of("zero_bytes", profiles).features
    assert (f["top_dst_byte_share"], f["top_service_byte_share"]) == (None, None)
    assert (f["top_dst_flow_share"], f["top_service_flow_share"], f["max_dsts_per_service"]) == (1.0, 1.0, 1)


def test_subnet_coverage_counts(profiles):
    """of_254 counts only .1-.254 addresses and is None for IPv6; subnets by targeted addresses, then name."""
    assert fp_of("subnet_edges", profiles).features["subnet_coverage"] == [
        {"subnet": "10.20.0.0/24", "dsts": 3, "of_254": 0.004, "known": 0, "known_targeted": 0, "of_known": None,
         "unknown_targeted": 3},
        {"subnet": "fd00::/64", "dsts": 2, "of_254": None, "known": 0, "known_targeted": 0, "of_known": None,
         "unknown_targeted": 2},
        {"subnet": "10.10.0.0/24", "dsts": 1, "of_254": 0.004, "known": 13, "known_targeted": 1, "of_known": 0.077,
         "unknown_targeted": 0}]


def test_zero_received_and_upload_text(profiles):
    fp = fp_of("zero_rcvd", profiles)
    out = fp.features["by_direction"]["outbound"]
    assert out == {"flows": 3, "peers": 3, "blocked": 0, "sent": 150_005_000, "rcvd": 0, "sent_rcvd_ratio": None,
                   "zero_rcvd_edges": 3}
    assert fp.features["by_direction"]["east_west"]["sent_rcvd_ratio"] == 0.4
    assert [s.text for s in fp.signals if s.kind == "large_upload"] == \
        ["Lopsided outbound transfer: 143MB to 203.0.113.70 (nothing received)"]


def test_non_internal_source_is_inbound(profiles):
    fp = fp_of("external_source", profiles)
    bd = fp.features["by_direction"]
    assert bd["inbound"] == {"flows": 6, "peers": 1, "blocked": 0, "sent": 480, "rcvd": 1200, "sent_rcvd_ratio": 0.4,
                             "zero_rcvd_edges": 0}
    assert bd["east_west"] == bd["outbound"] == bd["transit"] == EMPTY_SPLIT


def test_short_and_zero_mean_edges(profiles):
    """A 2-flow edge has no timing; a zero mean interval has no CV (it stays None, never 0)."""
    cfg = Config()
    agg = fixture_agg("short_edges", cfg)
    f = fingerprint_agg(agg, profiles, cfg).features
    assert f["edge_timing"] == [{"dst": "10.10.0.20", "service": "445/tcp", "n": 5, "every_s": 0.0, "cv": None}]
    assert (f["regular_edges"], f["irregular_edges"], f["first_contact_ties"]) == (0, 0, 0)
    rows = {r["service"]: r for r in edge_table(agg, 40, cfg.min_timing_intervals)}
    assert rows["53/udp"] == {"dst": "10.10.0.10", "service": "53/udp", "internal": True, "flows": 2, "blocked": 0,
                              "sent": 160, "rcvd": 400, "offset_s": 0.0, "allowed": 2, "last_s": 20.0, "n_iv": 1,
                              "every_s": None, "cv": None}
    assert {k: rows["445/tcp"][k] for k in ("allowed", "offset_s", "last_s", "n_iv", "every_s", "cv")} == \
        {"allowed": 6, "offset_s": 5.0, "last_s": 5.0, "n_iv": 5, "every_s": 0.0, "cv": None}


def test_connection_rows_timing_threshold(profiles):
    """every_s and cv need min_intervals intervals; the F4 retry edge has 7."""
    agg = fixture_agg("F4")
    (row,) = edge_table(agg, 40, 5)
    assert {k: row[k] for k in ("allowed", "blocked", "n_iv", "every_s", "cv", "last_s")} == \
        {"allowed": 0, "blocked": 8, "n_iv": 7, "every_s": 30.0, "cv": 0.0, "last_s": 210.0}
    (row,) = edge_table(agg, 40, 8)
    assert (row["every_s"], row["cv"]) == (None, None)


def test_edge_sequence_is_first_contact_order():
    agg = fixture_agg("F8")
    seq = edge_sequence(agg, 3, 5)
    assert [(r["dst"], r["service"], r["offset_s"]) for r in seq] == \
        [("10.10.0.77", "3389/tcp", 0.0), ("10.10.0.90", "5985/tcp", 5.0), ("10.10.0.91", "5985/tcp", 8.0)]
    assert len(edge_sequence(agg)) == 7 and not any("note" in r for r in edge_sequence(agg, 2))
    # the table puts the timed edge first, then the blocked ones by flows and destination, and notes what it leaves out
    table = edge_table(agg, 2)
    assert [(r["dst"], r["service"], r["blocked"]) for r in table[:2]] == [("10.10.0.77", "3389/tcp", 0), ("10.10.0.90", "5985/tcp", 1)]
    assert table[2] == {"note": "5 more edges omitted"}


def test_connection_table_order():
    """Edges with measurable timing first (permitted ones by bytes, then blocked ones by flows), then the other permitted
    edges by bytes, then the fully blocked ones by flows; ties by destination, then service. A scan's one-flow blocked
    probes do not push a large transfer or a timed connection out of the table."""
    agg = fixture_agg("table_order")
    rows = edge_table(agg, 8, 5)
    # the three 1,400-byte edges: by destination, then service (by service first, 10.10.0.21 139/tcp would be second)
    assert [(r["dst"], r["service"]) for r in rows[:-1]] == [
        ("10.10.0.10", "53/udp"), ("198.51.100.7", "8443/tcp"), ("203.0.113.9", "443/tcp"), ("10.10.0.20", "139/tcp"),
        ("10.10.0.20", "445/tcp"), ("10.10.0.21", "139/tcp"), ("10.20.1.1", "3389/tcp"), ("10.20.0.1", "445/tcp")]
    assert rows[-1] == {"note": f"{len(agg.edges) - 8} more edges omitted"}
    # when 6 intervals are needed, the 6-flow DNS edge has no timing and sorts with the permitted edges by bytes
    assert [r["dst"] for r in edge_table(agg, 3, 6)[:3]] == ["198.51.100.7", "203.0.113.9", "10.10.0.10"]


def test_scan_with_one_permitted_rdp_flow_per_host_stays_scanning(profiles):
    """R11: a sweep with exactly one permitted RDP flow per host (half of them also one blocked retry) is scanning, not
    permitted admin-port fan-out: a scan's single permitted probe of a host is not admin-port use. A second permitted
    flow to a swept host is."""
    cfg = Config()
    kinds = [s.kind for s in fp_of("scan_one_rdp", profiles).signals]
    assert "horizontal_sweep" in kinds and "lateral_admin_fanout" not in kinds and "blocked_admin_fanout" not in kinds
    entity, flows, _ = FIXTURES["scan_one_rdp"]
    again = mk_agg(entity, T0, flows + [(60 + i * 0.5, f"10.20.0.{i + 1}", "3389/tcp", False, 60, 40) for i in range(5)], cfg)
    lateral = {s.kind: s.text for s in fingerprint_agg(again, profiles, cfg).signals}.get("lateral_admin_fanout")
    assert lateral == "Permitted admin-port fan-out (RDP ports) to 5 internal hosts"


def test_profile_subnet_index(demo6, tmp_path):
    """subnet_known counts the addresses with permitted traffic from any baseline source; derived, never saved."""
    p = demo6.state.profiles
    expected = {}
    for d in p.peer_sources:
        expected[subnet_of(d)] = expected.get(subnet_of(d), 0) + 1
    assert dict(p.subnet_known) == expected
    assert p.subnet_known_count("10.10.0.0/24") == 13 and p.subnet_known_count("10.99.0.0/24") == 0
    assert p.has_peer("10.10.0.10") and not p.has_peer("10.10.0.77")
    p.save(tmp_path / "profiles.json")
    assert "subnet_known" not in json.loads((tmp_path / "profiles.json").read_text())
    loaded = ProfileStore.load(tmp_path / "profiles.json")
    assert dict(loaded.subnet_known) == expected
    # a blocked-only edge adds nothing; a destination counts once however many sources reach it
    fresh = ProfileStore()
    fresh.update(fixture_agg("F2"))
    assert dict(fresh.subnet_known) == {}
    fresh.update(fixture_agg("F11"))
    fresh.update(fixture_agg("F11"))
    assert dict(fresh.subnet_known) == {"10.10.0.0/24": 6}


def test_v2_config_keys():
    cfg = Config()
    assert (cfg.retry_min_flows, cfg.auth_repeat_flows, cfg.broad_hosts, cfg.broad_services, cfg.min_timing_intervals) == \
        (6, 20, 10, 5, 5)
    assert sorted(AUTH_SERVICES) == ["22/tcp", "3389/tcp", "389/tcp", "445/tcp", "5985/tcp", "5986/tcp", "636/tcp",
                                     "88/tcp", "88/udp"]
    for k in ("retry_min_flows", "auth_repeat_flows", "broad_hosts", "broad_services", "min_timing_intervals"):
        assert Config(**{k: 1}).validate() == [f"{k} must be a whole number between 2 and ∞ (got 1)"]
        assert Config(**{k: 2.5}).validate() == [f"{k} must be a whole number between 2 and ∞ (got 2.5)"]
        assert Config(**{k: 2}).validate() == []


def test_demo_anomalies_v2(demo6):
    """The demo's flagged sessions and scores; .23 keeps a permitted admin-port fan-out and loses the
    blocked ratio (its blocked flows are the swept ones). Anomalies carry start/end, signal details
    and the connections in time order."""
    state, live = demo6.state, demo6.live_aggs
    rep = detect(live, state)
    by = {a["entity"]: a for a in rep["anomalies"]}
    assert {h: (a["session_id"].split("@")[1], a["nn_score"]) for h, a in by.items()} == {
        "10.10.1.15": ("20261206T160500Z", 0.8043), "10.10.1.23": ("20261206T084100Z", 0.5441),
        "10.10.1.40": ("20261206T030000Z", 0.5363), "10.10.1.41": ("20261206T030007Z", 0.5342),
        "10.10.1.42": ("20261206T030014Z", 0.5363), "10.10.1.43": ("20261206T030021Z", 0.5342)}
    a23 = by["10.10.1.23"]
    kinds = [s["kind"] for s in a23["signals"]]
    assert "high_deny_ratio" not in kinds
    assert {s["kind"]: s["text"] for s in a23["signals"]}["lateral_admin_fanout"] == \
        "Permitted admin-port fan-out (RDP ports) to 6 internal hosts"
    agg23 = next(a for a in live if a.session_id == a23["session_id"])
    assert (a23["start"], a23["end"]) == (agg23.start, agg23.end)
    assert a23["edges_in_time_order"] == edge_sequence(agg23, 40, state.cfg.min_timing_intervals)
    assert a23["edges"] == edge_table(agg23, 40, state.cfg.min_timing_intervals)
    fp = fingerprint_agg(agg23, state.profiles, state.cfg)
    assert [s["details"] for s in a23["signals"]] == [s.details for s in fp.signals]
    beacon = {s["kind"]: s for s in by["10.10.1.40"]["signals"]}["periodic_beacon"]
    assert beacon["text"] == "Metronomic periodic connections: 45.77.12.9 8443/tcp every 60s (cv 0.01 over 12 intervals)"
    assert by["10.10.1.40"]["features"]["external_beacon_dsts"] == ["45.77.12.9"]
    assert by["10.10.1.40"]["features"]["novel_admin_services"] == ["5985/tcp"]


def test_fixture_set_is_complete():
    assert {"F1", "F2", "F3", "F4", "F5", "F6", "F7", "F7b", "F8", "F9", "F10", "F11"} <= set(FIXTURES)
