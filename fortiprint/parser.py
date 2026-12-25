"""Parse FortiGate traffic logs (key=value syslog or FortiAnalyzer CSV exports)."""
from __future__ import annotations

import csv
import gzip
import io
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator

_KV_RE = re.compile(r'([A-Za-z0-9_]+)=("(?:[^"\\]|\\.)*"|\S*)')

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmp6", 132: "sctp"}

# Actions FortiOS uses for traffic that never completed / was blocked.
BLOCKED_ACTIONS = {"deny", "ip-conn", "blocked", "drop", "reject"}

# FortiOS writes a statistics log (logid 0000000020, action=accept) every 2 minutes for
# long-lived sessions, then the normal close log. With `set logtraffic-start enable` it also
# writes an action=start log. Counting those as flows would double count sessions and make
# every long-lived connection look like a 120-second beacon, so only the close log is kept.
INTERIM_LOGID = 20
SKIPPED_ACTIONS = {"start"}


@dataclass(slots=True)
class Flow:
    ts: float  # epoch seconds: eventtime of the log record (session close for most traffic logs)
    srcip: str
    dstip: str
    dstport: int
    proto: int
    action: str
    sentbyte: int = 0
    rcvdbyte: int = 0
    duration: float = 0.0
    srcintf: str = ""
    dstintf: str = ""
    policyid: str = ""
    user: str = ""

    @property
    def service(self) -> str:
        """Port/protocol key, e.g. '445/tcp'. ICMP has no port."""
        p = PROTO_NAMES.get(self.proto, str(self.proto))
        if self.proto in (1, 58):
            return p
        return f"{self.dstport}/{p}"

    @property
    def blocked(self) -> bool:
        return self.action in BLOCKED_ACTIONS


def _int(v: str | None, default: int = 0) -> int:
    try:
        return int(v) if v not in (None, "") else default
    except ValueError:
        return default


def _parse_tz(tz: str | None) -> timezone:
    if not tz:
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", tz.strip())
    if not m:
        return timezone.utc
    sign = 1 if m.group(1) == "+" else -1
    return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))


def _timestamp(rec: dict[str, str]) -> float | None:
    ev = rec.get("eventtime")
    if ev and ev.lstrip("-").isdigit():
        n = int(ev)
        # FortiOS 6.x: seconds, 7.x: nanoseconds (sometimes microseconds).
        if n > 1e17:
            return n / 1e9
        if n > 1e14:
            return n / 1e6
        if n > 1e11:
            return n / 1e3
        return float(n)
    d, t = rec.get("date"), rec.get("time")
    if d and t:
        try:
            dt = datetime.strptime(f"{d} {t}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
        return dt.replace(tzinfo=_parse_tz(rec.get("tz"))).timestamp()
    return None


def record_to_flow(rec: dict[str, str]) -> Flow | None:
    """Convert a parsed key/value record to a Flow. Non-traffic logs return None."""
    if rec.get("type", "traffic") != "traffic":
        return None
    src, dst = rec.get("srcip"), rec.get("dstip")
    ts = _timestamp(rec)
    if not src or not dst or ts is None:
        return None
    action = (rec.get("action") or "").lower()
    if action in SKIPPED_ACTIONS or _int(rec.get("logid"), -1) == INTERIM_LOGID:
        return None
    return Flow(
        ts=ts,
        srcip=src,
        dstip=dst,
        dstport=_int(rec.get("dstport")),
        proto=_int(rec.get("proto"), 6),
        action=action,
        sentbyte=_int(rec.get("sentbyte")),
        rcvdbyte=_int(rec.get("rcvdbyte")),
        duration=float(_int(rec.get("duration"))),
        srcintf=rec.get("srcintf", ""),
        dstintf=rec.get("dstintf", ""),
        policyid=rec.get("policyid", ""),
        user=rec.get("user", ""),
    )


def parse_kv_line(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in _KV_RE.findall(line):
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1].replace('\\"', '"')
        out[k] = v
    return out


def parse_line(line: str) -> Flow | None:
    return record_to_flow(parse_kv_line(line))


def _open_text(path: Path) -> io.TextIOBase:
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def read_flows(paths: Iterable[str | Path]) -> Iterator[Flow]:
    """Yield flows from FortiGate kv log files or CSV exports (optionally .gz)."""
    for p in paths:
        path = Path(p)
        with _open_text(path) as fh:
            first = fh.readline()
            if not first:
                continue
            is_csv = "srcip" in first and "=" not in first and "," in first
            if is_csv:
                reader = csv.DictReader(fh, fieldnames=next(csv.reader([first])))
                for rec in reader:
                    flow = record_to_flow({k: (v or "") for k, v in rec.items() if k})
                    if flow:
                        yield flow
            else:
                for line in [first, *fh]:
                    flow = parse_line(line)
                    if flow:
                        yield flow
