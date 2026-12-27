"""Synthetic FortiGate traffic for demos and tests.

Baseline: 10 days of ordinary workstation and admin activity.
Live day: ordinary activity plus three planted scenarios:
  * 10.10.1.23  - compromised workstation: sweep, RDP fan-out, large upload  (OUTLIER)
  * 10.10.1.40-43 - identical 03:00 automation: WinRM/SMB + C2 beacon         (CLUSTER)
  * 10.10.1.15  - user workstation suddenly doing RDP/SMB admin work          (OUTLIER, lower risk)

Opt-in inbound traffic from external source IPs (`generate(..., inbound=True)`, `fortiprint synth --inbound`; off by
default, so the default logs stay byte for byte what they were). Its lines are added to the logs above, which are
otherwise unchanged; it is analysed only with Settings -> Sources "all" (`--sources all`), and its ground truth is written
to truth.json:
  * baseline days: four external clients of the published web service (10.10.0.30:443), steady inbound flows;
  * live day: (a) two new scanners sweeping admin ports over 120 and 90 internal hosts, almost every flow denied;
    (b) a brute-force-like burst at the SSH bastion 10.10.0.39 (RDP denied, then SSH denied, then permitted);
    (c) two returning clients; (d) a new client in the /24 of a baseline client.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

WORKSTATIONS = [f"10.10.1.{i}" for i in range(10, 60)]
ADMINS = ["10.10.2.5", "10.10.2.6"]
DCS = ["10.10.0.10", "10.10.0.11"]
FILESRV = "10.10.0.20"
APPSRV = "10.10.0.30"
SERVERS = [f"10.10.0.{i}" for i in range(30, 40)]
EXTERNAL = [f"{a}.{b}.{c}.{d}" for a, b, c, d in
            [(52, 96, 1 + i % 7, 10 + i) for i in range(30)] + [(142, 250, 70 + i % 5, 20 + i) for i in range(30)]]
SERVICE_NAMES = {(53, 17): "DNS", (88, 6): "KERBEROS", (389, 6): "LDAP", (445, 6): "SMB",
                 (443, 6): "HTTPS", (3389, 6): "RDP", (22, 6): "SSH", (5985, 6): "WINRM",
                 (8443, 6): "tcp/8443", (123, 17): "NTP"}

# The opt-in inbound scenario (generate(inbound=True)): external source IPs reaching published internal services. The
# same addresses as splunk_app/stress/gen.mjs --inbound; none of them is on the built-in threat-intel list.
WEB_SERVICE = (APPSRV, 443)         # published to the internet
BASTION = "10.10.0.39"              # its SSH (22/tcp) is published too; nothing else is reachable from outside
INBOUND_CLIENTS = ["81.2.69.142", "81.2.69.160", "89.160.20.112", "89.160.20.128"]  # baseline days
INBOUND_RETURNING = ["81.2.69.142", "89.160.20.112"]                               # (c) live day
INBOUND_KNOWN_NET = "81.2.69.192"   # (d) live day: new, in the /24 of a baseline client
INBOUND_SCANNERS = ["175.16.199.37", "202.196.224.18"]                              # (a) live day, new
INBOUND_BRUTE = "216.160.83.61"     # (b) live day, new


class Writer:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.lines: list[str] = []
        self.sid = 100000

    def flow(self, ts: float, src: str, dst: str, port: int, proto: int = 6, action: str = "close",
             sent: int | None = None, rcvd: int | None = None, duration: int | None = None,
             inbound: bool = False) -> None:
        """One traffic log line; `inbound`: from the internet (wan1) to an internal host, through the inbound policy."""
        r = self.rng
        self.sid += 1
        if action in ("deny", "timeout"):
            sent = sent if sent is not None else 60
            rcvd = 0
            duration = 0 if duration is None else duration
        sent = sent if sent is not None else r.randint(300, 4000)
        rcvd = rcvd if rcvd is not None else r.randint(500, 60000)
        duration = duration if duration is not None else r.randint(0, 30)
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        dstintf = "port3" if dst.startswith("10.") else "wan1"
        srcintf, role, policy = ("wan1", "wan", 20) if inbound else ("port2", "lan", 1 if dstintf == "wan1" else 5)
        svc = SERVICE_NAMES.get((port, proto), f"{'udp' if proto == 17 else 'tcp'}/{port}")
        self.lines.append(
            f'date={dt:%Y-%m-%d} time={dt:%H:%M:%S} eventtime={int(ts * 1e9)} tz="+0000" '
            f'logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" '
            f'srcip={src} srcport={r.randint(49152, 65535)} srcintf="{srcintf}" srcintfrole="{role}" '
            f'dstip={dst} dstport={port} dstintf="{dstintf}" sessionid={self.sid} proto={proto} '
            f'action="{action}" policyid={policy} policytype="policy" '
            f'service="{svc}" duration={duration} sentbyte={sent} rcvdbyte={rcvd} '
            f'sentpkt={max(1, sent // 500)} rcvdpkt={max(0, rcvd // 1200)}'
        )


def flow_line(f) -> str:
    """One FortiGate key=value traffic log line for a parsed Flow (tests write logs from flows with it)."""
    dt = datetime.fromtimestamp(f.ts, tz=timezone.utc)
    return (f'date={dt:%Y-%m-%d} time={dt:%H:%M:%S} eventtime={round(f.ts * 1e9)} tz="+0000" '
            f'logid="0000000013" type="traffic" subtype="forward" srcip={f.srcip} srcport=51000 '
            f'dstip={f.dstip} dstport={f.dstport} proto={f.proto} action="{f.action}" '
            f'duration={int(f.duration)} sentbyte={f.sentbyte} rcvdbyte={f.rcvdbyte}')


def _host_favourites(rng: random.Random, host: str) -> list[str]:
    hr = random.Random(f"fav-{host}")
    return hr.sample(EXTERNAL[:20], 6) + hr.sample(EXTERNAL[20:], 4)


def normal_session(w: Writer, host: str, start: float, minutes: float, admin: bool = False) -> None:
    rng = w.rng
    fav = _host_favourites(rng, host)
    dc = DCS[int(host.rsplit('.', 1)[1]) % 2]
    t = start
    # logon-ish burst: Kerberos, LDAP, DNS, SMB to DC (GPO), file share
    for port, proto in [(53, 17), (88, 6), (389, 6), (445, 6), (88, 6), (53, 17)]:
        w.flow(t, host, dc, port, proto)
        t += rng.uniform(0.05, 0.6)
    w.flow(t, host, FILESRV, 445)
    end = start + minutes * 60
    while t < end:
        t += rng.expovariate(1 / 25)
        a = rng.random()
        if a < 0.55:  # browse
            w.flow(t, host, dc, 53, 17, sent=80, rcvd=200, duration=0)
            for _ in range(rng.randint(2, 6)):
                dst = rng.choice(fav) if rng.random() < 0.8 else rng.choice(EXTERNAL)
                w.flow(t + rng.uniform(0.05, 1.0), host, dst, 443)
        elif a < 0.70:
            w.flow(t, host, APPSRV, 443)
        elif a < 0.82:
            w.flow(t, host, FILESRV, 445, sent=rng.randint(1000, 200000))
        elif a < 0.90:
            w.flow(t, host, dc, 389)
        elif admin:
            srv = rng.choice(SERVERS)
            port = rng.choice([3389, 22, 5985, 445])
            w.flow(t, host, srv, port, duration=rng.randint(30, 900))
        else:
            w.flow(t, host, dc, 88)


def compromised_session(w: Writer, host: str, start: float) -> None:
    rng = w.rng
    normal_session(w, host, start, minutes=3)
    t = start + 200
    # SMB / RDP sweep of server + admin VLANs at machine speed
    targets = [f"10.10.0.{i}" for i in range(1, 60)] + [f"10.10.2.{i}" for i in range(1, 30)]
    for dst in targets:
        for port in (445, 3389):
            live = dst in SERVERS or dst in DCS or dst == FILESRV
            w.flow(t, host, dst, port, action="close" if live else rng.choice(["deny", "timeout"]),
                   sent=None if live else 60)
            t += rng.uniform(0.01, 0.06)
    t += 30
    for srv in SERVERS[1:7]:
        w.flow(t, host, srv, 3389, duration=rng.randint(20, 120))
        t += rng.uniform(5, 20)
    t += 60
    for _ in range(4):
        w.flow(t, host, "185.220.101.47", 443, sent=rng.randint(150_000_000, 250_000_000),
               rcvd=rng.randint(20_000, 60_000), duration=rng.randint(60, 200))
        t += rng.uniform(30, 90)


def automation_session(w: Writer, host: str, start: float) -> None:
    rng = w.rng
    t = start
    w.flow(t, host, DCS[0], 53, 17, sent=80, rcvd=200, duration=0)
    w.flow(t + 0.2, host, DCS[0], 88)
    t += 1
    w.flow(t, host, APPSRV, 5985, duration=12)
    w.flow(t + 2.1, host, FILESRV, 445, sent=40_000)
    w.flow(t + 3.0, host, "45.77.12.9", 8443, sent=5_000, rcvd=1_200_000)
    t += 60
    for _ in range(12):
        w.flow(t, host, "45.77.12.9", 8443, sent=rng.randint(400, 600), rcvd=rng.randint(200, 300), duration=1)
        t += 60 + rng.uniform(-0.5, 0.5)


def admin_like_session(w: Writer, host: str, start: float) -> None:
    rng = w.rng
    normal_session(w, host, start, minutes=4)
    t = start + 120
    for srv in (SERVERS[2], SERVERS[5], SERVERS[7]):
        w.flow(t, host, srv, 3389, duration=rng.randint(60, 400))
        w.flow(t + 3, host, srv, 445, sent=rng.randint(10_000, 900_000))
        t += rng.uniform(40, 90)


# ------------------------------------------------------------------ inbound (opt-in)
class _Tally:
    """What one inbound scenario wrote: flows, denied and permitted flows, the internal hosts and services it reached."""

    def __init__(self) -> None:
        self.flows = self.denied = self.permitted = 0
        self.targets: set[str] = set()
        self.services: set[str] = set()

    def add(self, w: Writer, ts: float, src: str, dst: str, port: int, action: str = "close", **kw) -> None:
        w.flow(ts, src, dst, port, action=action, inbound=True, **kw)
        self.flows += 1
        if action == "deny":
            self.denied += 1
        else:
            self.permitted += 1
        self.targets.add(dst)
        self.services.add(f"{port}/tcp")

    def truth(self) -> dict:
        return {"flows": self.flows, "denied": self.denied, "permitted": self.permitted,
                "targets": len(self.targets), "services": sorted(self.services, key=lambda x: int(x.split("/")[0]))}


def web_client_session(w: Writer, src: str, start: float, t: _Tally | None = None) -> None:
    """An external client of the published web service: a few page loads, every flow permitted."""
    rng = w.rng
    host, port = WEB_SERVICE
    ts = start
    for _ in range(rng.randint(8, 16)):
        kw = {"sent": rng.randint(400, 3000), "rcvd": rng.randint(2000, 90000), "duration": rng.randint(0, 20)}
        if t is None:
            w.flow(ts, src, host, port, inbound=True, **kw)
        else:
            t.add(w, ts, src, host, port, **kw)
        ts += rng.uniform(2, 40)


def inbound_scan(w: Writer, src: str, start: float, targets: list[str], ports: tuple[int, ...], gap: tuple[float, float]) -> dict:
    """(a) A horizontal scan from the internet: each target on each port; only the bastion's SSH is permitted."""
    rng, t, ts = w.rng, _Tally(), start
    for dst in targets:
        for port in ports:
            if dst == BASTION and port == 22:
                t.add(w, ts, src, dst, port, sent=rng.randint(60, 200), rcvd=rng.randint(40, 400), duration=0)
            else:
                t.add(w, ts, src, dst, port, action="deny")
            ts += rng.uniform(*gap)
    return t.truth()


def inbound_brute(w: Writer, src: str, start: float) -> dict:
    """(b) At the bastion: RDP (not published) denied 6 times, then an SSH burst denied 24 times, then permitted 10 times."""
    rng, t, ts = w.rng, _Tally(), start
    for _ in range(6):
        t.add(w, ts, src, BASTION, 3389, action="deny")
        ts += rng.uniform(2, 5)
    for i in range(34):
        if i < 24:
            t.add(w, ts, src, BASTION, 22, action="deny")
        else:
            t.add(w, ts, src, BASTION, 22, sent=rng.randint(2000, 4000), rcvd=rng.randint(2000, 5000), duration=rng.randint(3, 20))
        ts += rng.uniform(1, 4)
    out = t.truth()
    out["permitted_after_block"] = {"flows": 10, "services": ["22/tcp"]}  # SSH starts after the fully blocked RDP edge
    return out


def inbound_baseline_day(w: Writer, day: datetime) -> None:
    """A baseline day's inbound traffic: each client of the published web service in the morning and, often, the afternoon."""
    rng = w.rng
    for src in INBOUND_CLIENTS:
        if rng.random() < 0.9:
            web_client_session(w, src, (day + timedelta(hours=9, minutes=rng.uniform(0, 120))).timestamp())
        if rng.random() < 0.7:
            web_client_session(w, src, (day + timedelta(hours=14, minutes=rng.uniform(0, 180))).timestamp())


def inbound_live_day(w: Writer, day: datetime) -> list[dict]:
    """The live day's inbound scenarios (a)-(d), with what each wrote."""
    at = lambda h, m: (day + timedelta(hours=h, minutes=m)).timestamp()  # noqa: E731
    hhmm = lambda h, m: f"{h:02d}:{m:02d}"  # noqa: E731
    out = []
    sweep = [f"10.10.0.{i}" for i in range(1, 61)] + [f"10.10.1.{i}" for i in range(1, 61)]
    out.append({"name": "inbound_scan", "kind": "a", "hosts": [INBOUND_SCANNERS[0]], "at": hhmm(1, 12), "baseline_class": "new",
                **inbound_scan(w, INBOUND_SCANNERS[0], at(1, 12), sweep, (22, 3389), (0.02, 0.1))})
    sweep2 = [f"10.10.1.{i}" for i in range(1, 61)] + [f"10.10.2.{i}" for i in range(1, 31)]
    out.append({"name": "inbound_scan", "kind": "a", "hosts": [INBOUND_SCANNERS[1]], "at": hhmm(1, 40), "baseline_class": "new",
                **inbound_scan(w, INBOUND_SCANNERS[1], at(1, 40), sweep2, (445, 5985), (0.5, 2.0))})
    out.append({"name": "inbound_bruteforce", "kind": "b", "hosts": [INBOUND_BRUTE], "at": hhmm(4, 20), "baseline_class": "new",
                **inbound_brute(w, INBOUND_BRUTE, at(4, 20))})
    t = _Tally()
    for i, src in enumerate(INBOUND_RETURNING):
        web_client_session(w, src, at(9, 10 + 25 * i), t)
    out.append({"name": "inbound_returning", "kind": "c", "hosts": list(INBOUND_RETURNING), "at": hhmm(9, 10), "baseline_class": "returning",
                **t.truth()})
    t = _Tally()
    web_client_session(w, INBOUND_KNOWN_NET, at(10, 5), t)
    out.append({"name": "inbound_new_in_known_net", "kind": "d", "hosts": [INBOUND_KNOWN_NET], "at": hhmm(10, 5),
                "known_net": INBOUND_KNOWN_NET.rsplit(".", 1)[0] + ".0/24", "baseline_class": "new_in_known_net", **t.truth()})
    return out


def drop_inbound_truth(out_dir: Path) -> bool:
    """Remove out_dir/truth.json when an inbound run wrote it (it carries "inbound"): logs written over that run's no longer
    match its ground truth. Any other truth.json (unreadable, or without "inbound") is left alone. True when one was removed."""
    p = out_dir / "truth.json"
    try:
        old = json.loads(p.read_text())
    except (OSError, ValueError):
        return False
    if not (isinstance(old, dict) and "inbound" in old):
        return False
    p.unlink()
    return True


def generate(out_dir: Path, seed: int = 7, days: int = 10, inbound: bool = False) -> tuple[Path, Path]:
    """baseline.log (`days` days from 2026-11-30) and live.log (the day after) in out_dir; with `inbound` also the inbound
    scenario's lines (their own random stream, so every other line is as without it) and its ground truth, truth.json.
    The truth.json of an earlier inbound run in out_dir is removed first (drop_inbound_truth): without `inbound` none is
    written again, so no stale ground truth stays beside logs without inbound lines."""
    rng = random.Random(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    drop_inbound_truth(out_dir)
    day0 = datetime(2026, 11, 30, tzinfo=timezone.utc)

    def day_sessions(w: Writer, day: datetime, skip: set[str] = frozenset()) -> None:
        for host in WORKSTATIONS + ADMINS:
            if host in skip or rng.random() < 0.08:  # occasional absence
                continue
            admin = host in ADMINS
            m = day + timedelta(hours=8, minutes=rng.uniform(0, 75))
            normal_session(w, host, m.timestamp(), minutes=rng.uniform(40, 120), admin=admin)
            if rng.random() < 0.7:
                a = day + timedelta(hours=13, minutes=rng.uniform(15, 60))
                normal_session(w, host, a.timestamp(), minutes=rng.uniform(30, 90), admin=admin)

    wb = Writer(rng)
    for d in range(days):
        day_sessions(wb, day0 + timedelta(days=d))
    base_path = out_dir / "baseline.log"
    # the inbound lines: a random stream and session ids of their own, after the other lines (the baseline file is in
    # writing order, the live file in time order)
    wi = Writer(random.Random(f"{seed}:inbound"))
    wi.sid = 900000
    if inbound:
        for d in range(days):
            inbound_baseline_day(wi, day0 + timedelta(days=d))
    base_path.write_text("\n".join(wb.lines + wi.lines) + "\n")
    base_inbound = len(wi.lines)

    wl = Writer(rng)
    live_day = day0 + timedelta(days=days)
    day_sessions(wl, live_day, skip={"10.10.1.23"})
    compromised_session(wl, "10.10.1.23", (live_day + timedelta(hours=8, minutes=41)).timestamp())
    for i, host in enumerate(["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]):
        automation_session(wl, host, (live_day + timedelta(hours=3, seconds=7 * i)).timestamp())
    admin_like_session(wl, "10.10.1.15", (live_day + timedelta(hours=16, minutes=5)).timestamp())
    live_path = out_dir / "live.log"
    wi.lines = []
    scenarios = inbound_live_day(wi, live_day) if inbound else []
    live_path.write_text("\n".join(sorted(wl.lines + wi.lines, key=lambda l: l.split("eventtime=")[1][:19])) + "\n")
    if inbound:
        truth = {
            "seed": seed, "day": f"{live_day:%Y-%m-%d}", "baseline": [f"{day0:%Y-%m-%d}", f"{day0 + timedelta(days=days - 1):%Y-%m-%d}"],
            "attacks": [{"name": "compromised", "hosts": ["10.10.1.23"], "at": "08:41"},
                        {"name": "automation", "hosts": ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"], "at": "03:00"},
                        {"name": "admin_like", "hosts": ["10.10.1.15"], "at": "16:05"}],
            "inbound": {
                "note": "external source IPs: analysed only with Sources all; baseline_class is each scenario's class against a "
                        "baseline built with Sources all (one built with Sources internal: outside the baseline's scope)",
                "published": [{"host": WEB_SERVICE[0], "service": f"{WEB_SERVICE[1]}/tcp"}, {"host": BASTION, "service": "22/tcp"}],
                "baseline_clients": list(INBOUND_CLIENTS), "scenarios": scenarios,
                "lines": {"baseline": base_inbound, "live": len(wi.lines)},
            },
        }
        (out_dir / "truth.json").write_text(json.dumps(truth, indent=1) + "\n")
    return base_path, live_path
