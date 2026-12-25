"""Synthetic FortiGate traffic for demos and tests.

Baseline: 10 days of ordinary workstation and admin activity.
Live day: ordinary activity plus three planted scenarios:
  * 10.10.1.23  - compromised workstation: sweep, RDP fan-out, large upload  (OUTLIER)
  * 10.10.1.40-43 - identical 03:00 automation: WinRM/SMB + C2 beacon         (CLUSTER)
  * 10.10.1.15  - user workstation suddenly doing RDP/SMB admin work          (OUTLIER, lower risk)
"""
from __future__ import annotations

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


class Writer:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.lines: list[str] = []
        self.sid = 100000

    def flow(self, ts: float, src: str, dst: str, port: int, proto: int = 6, action: str = "close",
             sent: int | None = None, rcvd: int | None = None, duration: int | None = None) -> None:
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
        svc = SERVICE_NAMES.get((port, proto), f"{'udp' if proto == 17 else 'tcp'}/{port}")
        self.lines.append(
            f'date={dt:%Y-%m-%d} time={dt:%H:%M:%S} eventtime={int(ts * 1e9)} tz="+0000" '
            f'logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" '
            f'srcip={src} srcport={r.randint(49152, 65535)} srcintf="port2" srcintfrole="lan" '
            f'dstip={dst} dstport={port} dstintf="{dstintf}" sessionid={self.sid} proto={proto} '
            f'action="{action}" policyid={1 if dstintf == "wan1" else 5} policytype="policy" '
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


def generate(out_dir: Path, seed: int = 7, days: int = 10) -> tuple[Path, Path]:
    rng = random.Random(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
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
    base_path.write_text("\n".join(wb.lines) + "\n")

    wl = Writer(rng)
    live_day = day0 + timedelta(days=days)
    day_sessions(wl, live_day, skip={"10.10.1.23"})
    compromised_session(wl, "10.10.1.23", (live_day + timedelta(hours=8, minutes=41)).timestamp())
    for i, host in enumerate(["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]):
        automation_session(wl, host, (live_day + timedelta(hours=3, seconds=7 * i)).timestamp())
    admin_like_session(wl, "10.10.1.15", (live_day + timedelta(hours=16, minutes=5)).timestamp())
    live_path = out_dir / "live.log"
    live_path.write_text("\n".join(sorted(wl.lines, key=lambda l: l.split("eventtime=")[1][:19])) + "\n")
    return base_path, live_path
