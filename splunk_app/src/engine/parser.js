// FortiGate traffic log parsing (key=value syslog or CSV), mirroring fortiprint/parser.py.
const KV_RE = /([A-Za-z0-9_]+)=("(?:[^"\\]|\\.)*"|\S*)/g;
export const PROTO_NAMES = { 1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmp6", 132: "sctp" };
export const BLOCKED_ACTIONS = new Set(["deny", "ip-conn", "blocked", "drop", "reject"]);
// Long-lived sessions also produce statistics logs (logid 20) every 2 minutes, and
// logtraffic-start adds action=start logs; only the close log is a flow (as in parser.py).
export const INTERIM_LOGID = 20;
export const SKIPPED_ACTIONS = new Set(["start"]);

export function serviceOf(dstport, proto) {
  const p = PROTO_NAMES[proto] ?? String(proto);
  if (proto === 1 || proto === 58) return p;
  return `${dstport}/${p}`;
}

const int = (v, d = 0) => {
  if (v === undefined || v === null || v === "") return d;
  const n = Number(v);
  return Number.isInteger(n) ? n : d;
};

function parseTz(tz) {
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec((tz || "").trim());
  if (!m) return 0;
  return (m[1] === "+" ? 1 : -1) * (Number(m[2]) * 3600 + Number(m[3]) * 60);
}

export function timestampOf(rec) {
  const ev = rec.eventtime;
  if (ev && /^-?\d+$/.test(ev)) {
    const n = Number(ev);
    if (n > 1e17) return n / 1e9;
    if (n > 1e14) return n / 1e6;
    if (n > 1e11) return n / 1e3;
    return n;
  }
  if (rec.date && rec.time) {
    const m = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/.exec(`${rec.date} ${rec.time}`);
    if (!m) return null;
    const utc = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000;
    return utc - parseTz(rec.tz);
  }
  return null;
}

export function parseKvLine(line) {
  const out = {};
  for (const m of line.matchAll(KV_RE)) {
    let v = m[2];
    if (v.length >= 2 && v[0] === '"' && v[v.length - 1] === '"') v = v.slice(1, -1).replace(/\\"/g, '"');
    out[m[1]] = v;
  }
  return out;
}

export function recordToFlow(rec) {
  if ((rec.type ?? "traffic") !== "traffic") return null;
  const src = rec.srcip, dst = rec.dstip;
  const ts = timestampOf(rec);
  if (!src || !dst || ts === null) return null;
  const action = (rec.action || "").toLowerCase();
  if (SKIPPED_ACTIONS.has(action) || int(rec.logid, -1) === INTERIM_LOGID) return null;
  const dstport = int(rec.dstport), proto = int(rec.proto, 6);
  return {
    ts, srcip: src, dstip: dst, dstport, proto, action,
    sentbyte: int(rec.sentbyte), rcvdbyte: int(rec.rcvdbyte),
    duration: int(rec.duration), user: rec.user || "",
    service: serviceOf(dstport, proto), blocked: BLOCKED_ACTIONS.has(action),
  };
}

export const parseLine = (line) => recordToFlow(parseKvLine(line));

function splitCsvLine(line) {
  const out = []; let cur = "", q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') q = false;
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

/** Parse a whole text blob (kv syslog or CSV with header). */
export function parseText(text) {
  const lines = text.split(/\r?\n/);
  const flows = [];
  const first = lines.find((l) => l.trim()) || "";
  if (first.includes("srcip") && !first.includes("=") && first.includes(",")) {
    const header = splitCsvLine(first);
    for (const line of lines.slice(lines.indexOf(first) + 1)) {
      if (!line.trim()) continue;
      const vals = splitCsvLine(line);
      const rec = {};
      header.forEach((h, i) => { if (h) rec[h] = vals[i] ?? ""; });
      const f = recordToFlow(rec);
      if (f) flows.push(f);
    }
  } else {
    for (const line of lines) {
      const f = line && parseLine(line);
      if (f) flows.push(f);
    }
  }
  return flows;
}
