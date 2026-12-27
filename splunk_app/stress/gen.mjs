#!/usr/bin/env node
// Synthetic FortiGate traffic at enterprise scale, for stress tests.
//
//   node stress/gen.mjs --day 2026-11-02 --hosts 2000 --events 5000000 --out day.log.gz [--attacks --truth truth.json] [--inbound]
//
// One UTC day of forward-traffic logs (key=value, like `fortiprint synth`):
//  * workstations (75%): logon burst, office hours, optional lunch break (a new
//    session), browsing / SaaS / file shares / apps, some left on overnight for
//    update checks;
//  * servers (15%): busy all day - DB/app/file peers, syslog, backups;
//  * IoT / printers (10%): cloud beacons every few minutes.
// Every host keeps the same peers, schedule and volume from day to day (seeded
// by host), so baseline days and the live day are comparable; the day seed only
// varies the details. --events is the approximate total of flow logs; about
// --noise more lines are FortiOS statistics (logid 20) and session-start logs,
// which the app must skip.
//
// --attacks plants four scenarios on the day (ground truth in --truth):
//   lateral  - workstation at 02:41: SMB sweep of 80 hosts, RDP/WinRM fan-out, upload + beacon
//   cluster  - four workstations at 03:00 running the same WinRM/SMB automation + C2 beacon
//   admin    - workstation arriving at 14:00 straight into SSH/RDP/SQL admin work
//   exfil    - workstation that logs on normally, then uploads ~2 GB to a new external host
//
// --inbound (opt-in, off by default: without it the output is byte for byte what it was) adds inbound traffic from
// external source IPs, analysed only with Settings -> Sources "all". Its lines come after all others, from a random stream
// of their own, so every other line is as without it. Without --attacks: the four clients of the published web service
// (10.0.2.10:443), each in the morning (p 0.9) and the afternoon (p 0.7). With --attacks, instead of those: the inbound
// scenarios (ground truth in --truth, "inbound"), and no other external source:
//   (a) inbound_scan       - two new scanners sweeping admin ports over 150 and 100 internal hosts, almost all denied
//   (b) inbound_bruteforce - RDP denied at the SSH bastion 10.0.5.22, then an SSH burst: denied, then permitted
//   (c) inbound_returning  - two of the four clients come back (the other two do not, that day)
//   (d) inbound_new_in_known_net - a new client in the /24 of a client of the other days
// The same addresses as `fortiprint synth --inbound`; none is on the built-in threat-intel list.
import { createWriteStream } from "node:fs";
import { createGzip } from "node:zlib";
import { parseArgs } from "node:util";

const { values: o } = parseArgs({ options: {
  day: { type: "string" }, hosts: { type: "string", default: "2000" }, events: { type: "string", default: "5000000" },
  seed: { type: "string", default: "fortiprint" }, attacks: { type: "boolean", default: false }, inbound: { type: "boolean", default: false },
  out: { type: "string" }, truth: { type: "string" }, noise: { type: "string", default: "0.05" },
} });
if (!o.day || !o.out) { console.error("usage: gen.mjs --day YYYY-MM-DD --out file.log[.gz] [--hosts N] [--events N] [--attacks] [--inbound]"); process.exit(2); }
const H = Number(o.hosts), E = Number(o.events), NOISE = Number(o.noise);
const DAY0 = Date.parse(`${o.day}T00:00:00Z`) / 1000;
const DAY = 86400;

// ---------------------------------------------------------------- randomness
function hash(s) { let h = 2166136261 >>> 0; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
function rng(seedStr) {
  let a = hash(seedStr);
  const r = () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  r.int = (lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
  r.uni = (lo, hi) => lo + r() * (hi - lo);
  r.exp = (mean) => -mean * Math.log(1 - r());
  r.norm = (mu = 0, sd = 1) => mu + sd * Math.sqrt(-2 * Math.log(1 - r())) * Math.cos(2 * Math.PI * r());
  r.pick = (arr) => arr[Math.floor(r() * arr.length)];
  r.sample = (arr, k) => { const c = arr.slice(); for (let i = 0; i < k && i < c.length; i++) { const j = i + Math.floor(r() * (c.length - i)); [c[i], c[j]] = [c[j], c[i]]; } return c.slice(0, k); };
  return r;
}
const G = rng(`${o.seed}:global`);

// ---------------------------------------------------------------- topology
const range = (a, b) => Array.from({ length: b - a }, (_, i) => a + i);
const DNS = ["10.0.0.10", "10.0.0.11"];
const DC = ["10.0.0.20", "10.0.0.21", "10.0.0.22", "10.0.0.23"];
const PROXY = "10.0.0.30", WSUS = "10.0.0.40", SYSLOG = "10.0.5.11", BACKUP = "10.0.5.20";
const FILESRV = range(10, 30).map((i) => `10.0.1.${i}`);
const APPSRV = range(10, 60).map((i) => `10.0.2.${i}`);
const APP_PORTS = [443, 8443, 1433, 3306, 5432, 443, 443];
const PRINTERS = range(10, 15).map((i) => `10.0.3.${i}`);
const FIRST_OCTETS = [13, 20, 23, 31, 34, 35, 40, 44, 52, 54, 62, 64, 74, 81, 91, 104, 107, 108, 128, 140, 142, 146, 151, 157, 162, 185, 199, 204, 208, 216];
const EXT = Array.from({ length: 20000 }, () => `${G.pick(FIRST_OCTETS)}.${G.int(0, 255)}.${G.int(0, 255)}.${G.int(1, 254)}`);
// Zipf popularity over the external pool
const ZIPF = (() => { const c = new Float64Array(EXT.length); let s = 0; for (let i = 0; i < c.length; i++) { s += 1 / Math.pow(i + 1, 1.05); c[i] = s; } for (let i = 0; i < c.length; i++) c[i] /= s; return c; })();
const zipf = (r) => { const u = r(); let lo = 0, hi = ZIPF.length - 1; while (lo < hi) { const m = (lo + hi) >> 1; if (ZIPF[m] < u) lo = m + 1; else hi = m; } return EXT[lo]; };

const nWs = Math.round(H * 0.75), nSrv = Math.round(H * 0.15), nIot = H - nWs - nSrv;
const ipOf = (net, i) => `10.${net}.${Math.floor(i / 250)}.${(i % 250) + 2}`;
const hosts = [
  ...range(0, nWs).map((i) => ({ role: "ws", ip: ipOf(20, i), i })),
  ...range(0, nSrv).map((i) => ({ role: "srv", ip: ipOf(30, i), i })),
  ...range(0, nIot).map((i) => ({ role: "iot", ip: ipOf(40, i), i })),
];

function profile(h) {
  const r = rng(`${o.seed}:profile:${h.ip}`);
  const p = { dns: r.pick(DNS), dc: r.pick(DC) };
  if (h.role === "ws") {
    Object.assign(p, {
      ext: Array.from({ length: r.int(12, 35) }, () => zipf(r)),
      apps: Array.from({ length: r.int(2, 6) }, () => [r.pick(APPSRV), r.pick(APP_PORTS)]),
      files: r.sample(FILESRV, r.int(1, 2)), printer: r.pick(PRINTERS),
      start: r.norm(8.4, 0.8), len: Math.max(4, r.norm(8.8, 1.0)), lunch: r() < 0.35, leftOn: r() < 0.5,
      weight: Math.exp(r.norm(0, 0.8)),
    });
  } else if (h.role === "srv") {
    Object.assign(p, {
      peers: Array.from({ length: r.int(3, 10) }, () => r() < 0.6 ? [r.pick(APPSRV), r.pick([1433, 3306, 5432, 443, 8443])] : [r.pick(FILESRV), 445]),
      ext: Array.from({ length: r.int(2, 6) }, () => zipf(r)),
      weight: Math.exp(r.norm(2.3, 0.8)),
    });
  } else {
    Object.assign(p, { cloud: Array.from({ length: r.int(1, 3) }, () => EXT[r.int(5000, 19999)]), port: r() < 0.3 ? 8883 : 443, period: r.uni(240, 900) });
  }
  return p;
}

// ---------------------------------------------------------------- output
const SVC = { "53/17": "DNS", "123/17": "NTP", "88/6": "KERBEROS", "389/6": "LDAP", "445/6": "SMB", "443/6": "HTTPS", "80/6": "HTTP",
  "3389/6": "RDP", "22/6": "SSH", "5985/6": "WINRM", "1433/6": "MS-SQL", "3306/6": "MYSQL", "5432/6": "PGSQL", "514/17": "SYSLOG",
  "8080/6": "tcp/8080", "8443/6": "tcp/8443", "8530/6": "tcp/8530", "9100/6": "tcp/9100", "8883/6": "tcp/8883", "135/6": "DCE-RPC" };
const pad = (n) => (n < 10 ? "0" : "") + n;
const DATE = new Date(DAY0 * 1000).toISOString().slice(0, 10);
const out = o.out.endsWith(".gz") ? createGzip({ level: 1 }) : null;
const file = createWriteStream(o.out);
if (out) out.pipe(file);
const sink = out || file;
let buf = [], lines = 0, flows = 0, sessid = 1e6;
async function flush(force = false) {
  if (!force && buf.length < 20000) return;
  if (!buf.length) return;
  const ok = sink.write(buf.join("\n") + "\n");
  buf = [];
  if (!ok) await new Promise((res) => sink.once("drain", res));
}
// inbound: from the internet (wan1) to an internal host, through the inbound policy (--inbound)
function line(ts, logid, src, dst, port, proto, action, sent, rcvd, dur, r, inbound = false) {
  const sod = Math.floor(ts - DAY0);
  const time = `${pad(Math.floor(sod / 3600))}:${pad(Math.floor(sod / 60) % 60)}:${pad(sod % 60)}`;
  const ext = !dst.startsWith("10.");
  const svc = SVC[`${port}/${proto}`] || `${proto === 17 ? "udp" : "tcp"}/${port}`;
  const [srcintf, role, policy] = inbound ? ["wan1", "wan", 20] : ["port2", "lan", ext ? 1 : 5];
  buf.push(`date=${DATE} time=${time} eventtime=${Math.round(ts * 1e6)}000 tz="+0000" logid="${logid}" type="traffic" subtype="forward" level="notice" vd="root" `
    + `srcip=${src} srcport=${r.int(49152, 65535)} srcintf="${srcintf}" srcintfrole="${role}" dstip=${dst} dstport=${port} dstintf="${ext ? "wan1" : "port3"}" `
    + `sessionid=${++sessid} proto=${proto} action="${action}" policyid=${policy} policytype="policy" service="${svc}" duration=${dur} `
    + `sentbyte=${sent} rcvdbyte=${rcvd} sentpkt=${Math.max(1, Math.floor(sent / 500))} rcvdpkt=${Math.floor(rcvd / 1200)}`);
  lines++;
}
/** One flow (plus, sometimes, the statistics / start logs FortiOS writes for it). */
function flow(r, ts, src, dst, port, proto = 6, { action, sent, rcvd, dur, inbound = false } = {}) {
  if (ts < DAY0 || ts >= DAY0 + DAY) return;
  action ??= r() < 0.012 ? "deny" : proto === 17 && r() < 0.3 ? "accept" : "close";
  const blocked = action === "deny" || action === "timeout";
  sent ??= blocked ? 60 : r.int(200, 6000);
  rcvd ??= blocked ? 0 : r.int(300, 80000);
  dur ??= blocked ? 0 : r.int(0, 40);
  line(ts, "0000000013", src, dst, port, proto, action, sent, rcvd, dur, r, inbound);
  flows++;
  if (!blocked && r() < NOISE) {
    if (r() < 0.6) line(Math.min(ts + 120, DAY0 + DAY - 0.001), "0000000020", src, dst, port, proto, "accept", Math.floor(sent / 2), Math.floor(rcvd / 2), 120, r, inbound);
    else line(ts, "0000000013", src, dst, port, proto, "start", 0, 0, 0, r, inbound);
  }
}

// ---------------------------------------------------------------- behaviour
const browse = (r, t, h, p) => { // one page load / app action: a small cluster of flows
  const a = r();
  if (a < 0.55) { const d = r() < 0.85 ? r.pick(p.ext) : zipf(r); flow(r, t, h, p.dns, 53, 17); for (let k = r.int(1, 4); k > 0; k--) flow(r, t + r.uni(0.05, 2), h, d, 443); return 2.5; }
  if (a < 0.70) { const [s, port] = r.pick(p.apps); for (let k = r.int(1, 3); k > 0; k--) flow(r, t + r.uni(0, 1.5), h, s, port); return 2; }
  if (a < 0.78) { flow(r, t, h, r.pick(p.files), 445); return 1; }
  if (a < 0.83) { flow(r, t, h, p.dc, r() < 0.5 ? 389 : 88); return 1; }
  if (a < 0.85) { flow(r, t, h, p.printer, 9100, 6, { sent: r.int(20000, 900000) }); return 1; }
  if (a < 0.95) { flow(r, t, h, p.dns, 53, 17); return 1; }
  flow(r, t, h, PROXY, 8080); flow(r, t + 0.2, h, zipf(r), r() < 0.8 ? 443 : 80); return 2;
};
const logon = (r, t, h, p, full = true) => {
  const steps = full
    ? [[p.dns, 53, 17], [p.dc, 88, 6], [p.dc, 389, 6], [p.dc, 445, 6], [p.dc, 88, 6], [p.dns, 53, 17], [p.dc, 135, 6], [WSUS, 8530, 6], [PROXY, 8080, 6]]
    : [[p.dns, 53, 17], [p.dc, 88, 6], [PROXY, 8080, 6]];
  for (const [d, port, proto] of steps) { flow(r, t, h, d, port, proto); t += r.uni(0.05, 0.8); }
  for (const f of p.files) { flow(r, t, h, f, 445); t += r.uni(0.1, 1); }
  for (const d of r.sample(p.ext, r.int(3, 8))) { flow(r, t, h, p.dns, 53, 17); flow(r, t + 0.1, h, d, 443); t += r.uni(0.2, 3); }
  return t;
};
function activity(r, h, p, t0, t1, n) { // n flows spread over [t0, t1) in page-load clusters
  let t = t0;
  const mean = Math.max(2, (t1 - t0) / Math.max(1, n / 2.2));
  while (t < t1) { t += r.exp(mean); if (t >= t1) break; browse(r, t, h, p); }
}

async function workstation(h, p, share, r, quietNight = false) {
  if (p.leftOn && !quietNight) for (const at of [r.uni(0.5, 5.5), r.uni(19, 23.5)].filter(() => r() < 0.7)) {
    let t = DAY0 + at * 3600; flow(r, t, h.ip, p.dns, 53, 17); flow(r, t + 0.3, h.ip, WSUS, 8530);
    for (const d of r.sample(p.ext, r.int(2, 5))) flow(r, (t += r.uni(1, 20)), h.ip, d, 443);
  }
  if (r() < 0.08) return; // day off
  const start = DAY0 + Math.max(5, Math.min(12, p.start + r.norm(0, 0.35))) * 3600;
  const end = start + Math.max(3, p.len + r.norm(0, 0.6)) * 3600;
  const segs = [];
  if (p.lunch && r() < 0.8) { const ls = DAY0 + r.uni(11.8, 13.0) * 3600, le = ls + r.uni(35, 70) * 60; segs.push([start, ls, true], [le, end, false]); }
  else segs.push([start, end, true]);
  const total = segs.reduce((a, [s, e]) => a + (e - s), 0);
  for (const [s, e, full] of segs) { const t = logon(r, s, h.ip, p, full); activity(r, h.ip, p, t, e, share * (e - s) / total); }
}
function server(h, p, share, r) {
  const t0 = DAY0 + r.uni(0, 30);
  for (let t = t0; t < DAY0 + DAY; t += 60 + r.uni(-0.5, 0.5)) flow(r, t, h.ip, SYSLOG, 514, 17, { action: "accept", sent: r.int(300, 3000), rcvd: 0 });
  if (r() < 0.8) { const t = DAY0 + r.uni(1, 2) * 3600; for (let k = 0; k < 6; k++) flow(r, t + k * 2, h.ip, BACKUP, 445, 6, { sent: r.int(5e7, 5e8), dur: r.int(300, 3000) }); }
  const n = Math.max(0, share - 1440), mean = DAY / Math.max(1, n / 2);
  for (let t = t0 + r.exp(mean); t < DAY0 + DAY; t += r.exp(mean)) {
    const a = r();
    if (a < 0.8) { const [d, port] = r.pick(p.peers); flow(r, t, h.ip, d, port); flow(r, t + r.uni(0, 0.5), h.ip, d, port); }
    else if (a < 0.95) { flow(r, t, h.ip, p.dns, 53, 17); flow(r, t + 0.1, h.ip, p.dc, 389); }
    else { flow(r, t, h.ip, r.pick(p.ext), 443); flow(r, t + 0.3, h.ip, "10.0.0.10", 123, 17); }
  }
}
function iot(h, p, r) {
  for (let t = DAY0 + r.uni(0, p.period), k = 0; t < DAY0 + DAY; t += p.period * r.uni(0.9, 1.1), k++) {
    const c = p.cloud[k % p.cloud.length];
    if (k % 10 === 0) flow(r, t - 0.2, h.ip, p.dns, 53, 17);
    flow(r, t, h.ip, c, p.port, 6, { sent: r.int(300, 1500), rcvd: r.int(200, 900) });
  }
}

// ---------------------------------------------------------------- attacks
const truth = { day: o.day, hosts: H, attacks: [] };
function attacks() {
  const ws = hosts.filter((h) => h.role === "ws");
  const pick = (i) => ws[i % ws.length];
  const r = rng(`${o.seed}:attacks:${o.day}`);
  const peers = ws.map((h) => h.ip);
  const c2 = "185.220.101.47", drop = "91.243.44.130";
  { // lateral movement at 02:41
    const h = pick(17), p = profile(h); let t = DAY0 + 2 * 3600 + 41 * 60 + r.uni(0, 30);
    t = logon(r, t, h.ip, p, false);
    for (const d of r.sample(peers, 80)) { const a = r(); flow(r, (t += r.uni(0.2, 1.2)), h.ip, d, 445, 6, a < 0.4 ? { action: "deny" } : a < 0.7 ? { action: "timeout" } : {}); }
    for (const d of r.sample(APPSRV, 12)) flow(r, (t += r.uni(0.5, 3)), h.ip, d, 3389);
    for (const d of r.sample(APPSRV, 5)) flow(r, (t += r.uni(0.5, 3)), h.ip, d, 5985);
    flow(r, (t += 5), h.ip, drop, 443, 6, { sent: 150e6, rcvd: 4000, dur: 600 });
    for (let k = 0; k < 15; k++) flow(r, (t += 60 + r.uni(-1, 1)), h.ip, drop, 443, 6, { sent: 900, rcvd: 400 });
    truth.attacks.push({ name: "lateral", hosts: [h.ip], at: "02:41" });
  }
  { // same automation on four workstations at 03:00
    const group = [333, 334, 335, 336].map(pick);
    for (const h of group) {
      const p = profile(h); let t = DAY0 + 3 * 3600 + r.uni(0, 20);
      flow(r, t, h.ip, p.dns, 53, 17);
      for (const s of APPSRV.slice(1, 4)) flow(r, (t += r.uni(0.5, 1.5)), h.ip, s, 5985);
      flow(r, (t += 1), h.ip, FILESRV[0], 445);
      flow(r, (t += 1), h.ip, c2, 8443, 6, { sent: 2000, rcvd: 30000 });
      for (let k = 0; k < 14; k++) flow(r, (t += 60 + r.uni(-2, 2)), h.ip, c2, 443, 6, { sent: 700, rcvd: 300 });
    }
    truth.attacks.push({ name: "cluster", hosts: group.map((h) => h.ip), at: "03:00" });
  }
  { // admin work from a user workstation at 14:00
    const h = pick(911), p = profile(h); let t = DAY0 + 14 * 3600 + r.uni(0, 60);
    t = logon(r, t, h.ip, p, true);
    for (const d of r.sample(APPSRV, 10)) flow(r, (t += r.uni(2, 20)), h.ip, d, 22, 6, { sent: r.int(5000, 90000), dur: r.int(60, 900) });
    for (const d of r.sample(APPSRV, 6)) flow(r, (t += r.uni(2, 20)), h.ip, d, 3389, 6, { sent: r.int(50000, 900000), dur: r.int(60, 900) });
    for (const d of r.sample(APPSRV, 4)) flow(r, (t += r.uni(2, 20)), h.ip, d, 1433);
    activity(r, h.ip, p, t, t + 3 * 3600, 600);
    truth.attacks.push({ name: "admin", hosts: [h.ip], at: "14:00", note: "this host's normal day is skipped" });
  }
  { // large upload early in a normal-looking session
    const h = pick(1200), p = profile(h); let t = DAY0 + 9 * 3600 + r.uni(0, 600);
    t = logon(r, t, h.ip, p, true);
    flow(r, (t += 30), h.ip, p.dns, 53, 17);
    for (let k = 0; k < 8; k++) flow(r, (t += r.uni(5, 40)), h.ip, "45.153.160.2", 443, 6, { sent: r.int(2e8, 3e8), rcvd: 5000, dur: 600 });
    activity(r, h.ip, p, t, t + 6 * 3600, 1500);
    truth.attacks.push({ name: "exfil", hosts: [h.ip], at: "09:00", note: "this host's normal day is skipped" });
  }
  // the night scenarios must start fresh sessions: no update checks on those hosts that day
  const of = (n) => truth.attacks.find((a) => a.name === n).hosts;
  return { skip: new Set([...of("admin"), ...of("exfil")]), quiet: new Set([...of("lateral"), ...of("cluster")]) };
}

// ---------------------------------------------------------------- inbound (opt-in: --inbound)
const WEB = ["10.0.2.10", 443];      // published to the internet (an app server)
const BASTION = "10.0.5.22";         // its SSH (22/tcp) is published too; nothing else is reachable from outside
const INBOUND_CLIENTS = ["81.2.69.142", "81.2.69.160", "89.160.20.112", "89.160.20.128"];
const INBOUND_RETURNING = ["81.2.69.142", "89.160.20.112"];          // (c)
const INBOUND_KNOWN_NET = "81.2.69.192";                            // (d) new, in the /24 of a client of the other days
const INBOUND_SCANNERS = ["175.16.199.37", "202.196.224.18"];        // (a) new
const INBOUND_BRUTE = "216.160.83.61";                              // (b) new
/** What one inbound scenario wrote: flows, denied and permitted flows (noise lines are not flows), internal hosts, services. */
function tally() {
  const t = { flows: 0, denied: 0, permitted: 0, targets: new Set(), services: new Set() };
  t.add = (r, ts, src, dst, port, opt = {}) => {
    if (ts < DAY0 || ts >= DAY0 + DAY) return;
    flow(r, ts, src, dst, port, 6, { action: "close", ...opt, inbound: true });
    t.flows++;
    if (opt.action === "deny") t.denied++; else t.permitted++;
    t.targets.add(dst); t.services.add(`${port}/tcp`);
  };
  t.truth = () => ({ flows: t.flows, denied: t.denied, permitted: t.permitted, targets: t.targets.size,
                     services: [...t.services].sort((x, y) => parseInt(x, 10) - parseInt(y, 10)) });
  return t;
}
/** An external client of the published web service: a few page loads, every flow permitted. */
function webClient(r, src, t0, tl) {
  let ts = t0;
  for (let k = r.int(8, 16); k > 0; k--) { tl.add(r, ts, src, WEB[0], WEB[1], { sent: r.int(400, 3000), rcvd: r.int(2000, 90000), dur: r.int(0, 20) }); ts += r.uni(2, 40); }
}
function inboundScan(r, src, t0, targets, ports, gap) {
  const t = tally();
  let ts = t0;
  for (const d of targets) for (const port of ports) {
    if (d === BASTION && port === 22) t.add(r, ts, src, d, port, { sent: r.int(60, 200), rcvd: r.int(40, 400), dur: 0 });
    else t.add(r, ts, src, d, port, { action: "deny" });
    ts += r.uni(...gap);
  }
  return t.truth();
}
/** The day's inbound lines (after every other line); with --attacks the scenarios, returned for the truth. */
function inbound() {
  const r = rng(`${o.seed}:inbound:${o.day}`);
  const h = (x) => DAY0 + x * 3600;
  if (!o.attacks) { // each client in the morning (most days) and the afternoon (many days)
    const any = tally(), came = [];
    for (const src of INBOUND_CLIENTS) {
      const was = any.flows;
      if (r() < 0.9) webClient(r, src, h(r.uni(9, 11)), any);
      if (r() < 0.7) webClient(r, src, h(r.uni(14, 17)), any);
      if (any.flows > was) came.push(src);
    }
    return { clients: came, scenarios: [] };
  }
  const scenarios = [];
  const at = (x) => `${pad(Math.floor(x))}:${pad(Math.round((x % 1) * 60))}`;
  const internal = hosts.filter((x) => x.role !== "iot").map((x) => x.ip);
  const sweep = [...r.sample(internal, 149), BASTION];
  scenarios.push({ name: "inbound_scan", kind: "a", hosts: [INBOUND_SCANNERS[0]], at: at(1.2), baseline_class: "new",
                   ...inboundScan(r, INBOUND_SCANNERS[0], h(1.2), sweep, [22, 3389], [0.02, 0.1]) });
  const sweep2 = r.sample(hosts.filter((x) => x.role === "ws").map((x) => x.ip), 100);
  scenarios.push({ name: "inbound_scan", kind: "a", hosts: [INBOUND_SCANNERS[1]], at: at(1 + 40 / 60), baseline_class: "new",
                   ...inboundScan(r, INBOUND_SCANNERS[1], h(1 + 40 / 60), sweep2, [445, 5985], [0.5, 2]) });
  { // (b) RDP (not published) denied 6 times, then SSH: denied 24 times, then permitted 10 times
    const t = tally();
    let ts = h(4 + 20 / 60);
    for (let k = 0; k < 6; k++) { t.add(r, ts, INBOUND_BRUTE, BASTION, 3389, { action: "deny" }); ts += r.uni(2, 5); }
    for (let k = 0; k < 34; k++) {
      t.add(r, ts, INBOUND_BRUTE, BASTION, 22, k < 24 ? { action: "deny" } : { sent: r.int(2000, 4000), rcvd: r.int(2000, 5000), dur: r.int(3, 20) });
      ts += r.uni(1, 4);
    }
    scenarios.push({ name: "inbound_bruteforce", kind: "b", hosts: [INBOUND_BRUTE], at: at(4 + 20 / 60), baseline_class: "new", ...t.truth(),
                     permitted_after_block: { flows: 10, services: ["22/tcp"] } });
  }
  { const t = tally(); INBOUND_RETURNING.forEach((src, i) => webClient(r, src, h(9 + (10 + 25 * i) / 60), t));
    scenarios.push({ name: "inbound_returning", kind: "c", hosts: INBOUND_RETURNING.slice(), at: at(9 + 10 / 60), baseline_class: "returning", ...t.truth() }); }
  { const t = tally(); webClient(r, INBOUND_KNOWN_NET, h(10 + 5 / 60), t);
    scenarios.push({ name: "inbound_new_in_known_net", kind: "d", hosts: [INBOUND_KNOWN_NET], at: at(10 + 5 / 60),
                     known_net: `${INBOUND_KNOWN_NET.split(".").slice(0, 3).join(".")}.0/24`, baseline_class: "new_in_known_net", ...t.truth() }); }
  return { clients: INBOUND_CLIENTS.slice(), scenarios };
}

// ---------------------------------------------------------------- main
const t0 = Date.now();
const profiles = hosts.map(profile);
const iotFlows = profiles.reduce((a, p, i) => a + (hosts[i].role === "iot" ? DAY / p.period * 1.1 : 0), 0);
const wsSrvWeight = profiles.reduce((a, p, i) => a + (hosts[i].role !== "iot" ? p.weight : 0), 0);
const budget = Math.max(0, E - iotFlows);
const { skip, quiet } = o.attacks ? attacks() : { skip: new Set(), quiet: new Set() };
for (let i = 0; i < hosts.length; i++) {
  const h = hosts[i], p = profiles[i], r = rng(`${o.seed}:day:${o.day}:${h.ip}`);
  if (skip.has(h.ip)) continue;
  if (h.role === "ws") await workstation(h, p, budget * p.weight / wsSrvWeight, r, quiet.has(h.ip));
  else if (h.role === "srv") server(h, p, budget * p.weight / wsSrvWeight, r);
  else iot(h, p, r);
  await flush();
}
if (o.inbound) {
  const before = lines;
  const { clients, scenarios } = inbound();
  truth.inbound = {
    note: "external source IPs: analysed only with Sources all; baseline_class is each scenario's class against a baseline built with Sources all (one built with Sources internal: outside the baseline's scope)",
    published: [{ host: WEB[0], service: `${WEB[1]}/tcp` }, { host: BASTION, service: "22/tcp" }],
    clients: o.attacks ? INBOUND_RETURNING.slice() : clients, baseline_clients: INBOUND_CLIENTS.slice(), scenarios, lines: lines - before,
  };
}
await flush(true);
await new Promise((res) => { sink.end(); file.on("finish", res); });
truth.lines = lines; truth.flows = flows;
if (o.truth) (await import("node:fs")).writeFileSync(o.truth, JSON.stringify(truth, null, 1));
console.error(`${o.day}: ${flows} flows, ${lines} lines (${H} hosts: ${nWs} workstations, ${nSrv} servers, ${nIot} IoT) in ${((Date.now() - t0) / 1000).toFixed(1)} s${o.attacks ? `; attacks on ${truth.attacks.map((a) => a.hosts.join("+")).join(", ")}` : ""}`
  + (o.inbound ? `; inbound (Sources all): ${truth.inbound.lines} lines from ${[...new Set([...truth.inbound.clients, ...truth.inbound.scenarios.flatMap((x) => x.hosts)])].join(", ")}` : ""));
