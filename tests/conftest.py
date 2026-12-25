"""Shared fixtures: the synthetic demo (days=6) and its baseline state, built once per test run."""
from types import SimpleNamespace

import pytest

from fortiprint.config import Config
from fortiprint.engine import build_baseline, to_aggs
from fortiprint.parser import read_flows
from fortiprint.sessionize import sessionize
from fortiprint.synth import generate


@pytest.fixture(scope="session")
def demo6(tmp_path_factory):
    """The days=6 demo: baseline state and live session aggregates. Tests must not change them
    (a test that changes state.cfg restores it)."""
    d = tmp_path_factory.mktemp("demo")
    base, live = generate(d, days=6)
    cfg = Config()
    state = build_baseline(to_aggs(sessionize(read_flows([base]), cfg), cfg), cfg)
    live_aggs = to_aggs(sessionize(read_flows([live]), cfg), cfg)
    return SimpleNamespace(state=state, live_aggs=live_aggs, base_log=base, live_log=live)
