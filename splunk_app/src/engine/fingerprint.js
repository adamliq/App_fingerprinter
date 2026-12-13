// Signal-first session fingerprints - a line-by-line port of fortiprint/fingerprint.py.
// Any change here must be mirrored in Python; tests/test_js_parity.py enforces it.
import { ADMIN_PORTS } from "./config.js";
import { subnetOf } from "./net.js";
import { isOk } from "./aggregate.js";
import { fmtBytes, pyFixed, pyRound, shortList, utcMinute } from "./pyfmt.js";

const SWEEP_EXEMPT = new Set(["53/udp", "443/tcp", "80/tcp", "123/udp"]);
const SEVERITY_WEIGHT = { 1: 2.0, 2: 4.0, 3: 6.0 };
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const sortedStr = (it) => [...it].sort(cmp);

function bucket(x) {
  if (x <= 0) return "0";
  return String(Math.floor(Math.log2(x + 1)));
}

const sig = (pillar, kind, severity, text, details = [], tags = []) => ({ pillar, kind, severity, text, details, tags });

export function fingerprintAgg(agg, profiles, cfg) {
  const edges = agg.edges;
  const n = agg.flows;
  const prof = profiles.get(agg.entity);
  const hasHistory = prof !== null && prof.sessions >= cfg.min_history;

  // ---------------------------------------------------------------- features
  const svcCount = new Map(), dstsPerSvc = new Map(), portsPerDst = new Map();
  const flowsPerDst = new Map(), bytesPerDst = new Map(), okPerDst = new Map(), internalOf = new Map();
  const add = (m, k, v) => { if (!m.has(k)) m.set(k, new Set()); m.get(k).add(v); };
  for (const e of edges) {
    svcCount.set(e.service, (svcCount.get(e.service) || 0) + e.flows);
    add(dstsPerSvc, e.service, e.dst);
    add(portsPerDst, e.dst, e.service);
    flowsPerDst.set(e.dst, (flowsPerDst.get(e.dst) || 0) + e.flows);
    const b = bytesPerDst.get(e.dst) || [0, 0];
    b[0] += e.sent; b[1] += e.rcvd; bytesPerDst.set(e.dst, b);
    okPerDst.set(e.dst, (okPerDst.get(e.dst) || false) || isOk(e));
    internalOf.set(e.dst, e.internal);
  }
  const dsts = [...internalOf.keys()];
  const internalDsts = dsts.filter((d) => internalOf.get(d));
  const blocked = edges.reduce((a, e) => a + e.blocked, 0);
  const sent = edges.reduce((a, e) => a + e.sent, 0);
  const rcvd = edges.reduce((a, e) => a + e.rcvd, 0);
  const meanDelta = n > 1 ? (agg.end - agg.start) / (n - 1) : 0;
  const topServices = [...svcCount.entries()].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]));
  const burst = agg.burst;

  const features = {
    flows: n, flows_after_window: agg.truncated, distinct_peers: dsts.length,
    internal_peers: internalDsts.length, external_peers: dsts.length - internalDsts.length,
    distinct_services: svcCount.size, blocked_flows: blocked,
    deny_ratio: n ? pyRound(blocked / n, 3) : 0, mean_delta_s: pyRound(meanDelta, 3),
    max_distinct_peers_per_burst: burst, bytes_sent: sent, bytes_rcvd: rcvd,
    duration_s: pyRound(agg.end - agg.start, 1), top_services: topServices.slice(0, 8),
    host_history_sessions: prof ? prof.sessions : 0,
  };

  const signals = [];

  // ---------------------------------------------------------------- NOVELTY
  if (!hasHistory) {
    signals.push(sig("novelty", "new_host", 1,
      `Host has little or no history (${features.host_history_sessions} prior sessions)`));
  } else {
    const okEdges = edges.filter(isOk);
    const novelSvcs = sortedStr(new Set(okEdges.map((e) => e.service).filter((s) => !prof.services.has(s))));
    if (novelSvcs.length) {
      const sev = novelSvcs.some((s) => s in ADMIN_PORTS) ? 3 : 2;
      signals.push(sig("novelty", "novel_service", sev,
        `Novel services for this host: ${shortList(novelSvcs)}`, novelSvcs, novelSvcs));
    }
    const novelInt = sortedStr(new Set(okEdges.filter((e) => e.internal && !prof.peers.has(e.dst)).map((e) => e.dst)));
    if (novelInt.length) {
      signals.push(sig("novelty", "novel_internal_peer", novelInt.length >= 3 ? 2 : 1,
        `Novel internal peers: ${novelInt.length} (${shortList(novelInt, 4)})`, novelInt));
    }
    const novelNets = sortedStr(new Set(okEdges.filter((e) => e.internal).map((e) => subnetOf(e.dst))
      .filter((s) => !prof.subnets.has(s))));
    if (novelNets.length) {
      signals.push(sig("novelty", "novel_internal_subnet", 2,
        `First contact with internal subnets: ${shortList(novelNets, 4)}`, novelNets));
    }
  }
  const rareExt = sortedStr(dsts.filter((d) =>
    !internalOf.get(d) && okPerDst.get(d)
    && profiles.peerPopularity(d, agg.entity) < cfg.rare_peer_max_sources
    && (prof === null || !prof.peers.has(d))
    && (flowsPerDst.get(d) >= 3 || bytesPerDst.get(d)[0] + bytesPerDst.get(d)[1] > 1_000_000)));
  if (rareExt.length) {
    signals.push(sig("novelty", "rare_external_peer", 2,
      `External peers no host in the baseline has used: ${shortList(rareExt, 4)}`, rareExt));
  }

  // ------------------------------------------------------------------- PACE
  if (burst >= cfg.burst_distinct) {
    signals.push(sig("pace", "machine_speed_fanout", 3,
      `Machine-speed internal fan-out: ${burst} distinct internal peers within ${pyFixed(cfg.burst_window, 0)}s`));
  }
  const beaconEdges = edges.filter((e) =>
    e.flows >= cfg.beacon_min_flows && e.iv_mean >= 5
    && e.iv_cv !== null && e.iv_cv !== undefined && e.iv_cv <= cfg.beacon_max_cv
    && !(prof !== null && prof.peers.has(e.dst)))
    .sort((a, b) => cmp(a.dst, b.dst) || cmp(a.service, b.service));
  if (beaconEdges.length) {
    const beacons = beaconEdges.map((e) => `${e.dst} ${e.service} every ${pyFixed(e.iv_mean, 0)}s (cv ${pyFixed(e.iv_cv, 2)})`);
    signals.push(sig("pace", "periodic_beacon", 3,
      `Metronomic periodic connections: ${shortList(beacons, 3)}`, beacons,
      sortedStr(new Set(beaconEdges.map((e) => e.service)))));
  }

  // -------------------------------------------------------------- STRUCTURE
  // Python: sorted(((count, key)), reverse=True) => count desc, then key desc
  const desc = (a, b) => b[0] - a[0] || cmp(b[1], a[1]);
  const sweeps = [...dstsPerSvc.entries()]
    .filter(([k, v]) => v.size >= cfg.sweep_hosts && !SWEEP_EXEMPT.has(k)).map(([k, v]) => [v.size, k]).sort(desc);
  if (sweeps.length) {
    signals.push(sig("structure", "horizontal_sweep", 3,
      "Horizontal sweep: " + sweeps.slice(0, 3).map(([c, k]) => `${c} hosts on ${k}`).join(", "),
      sweeps.map(([, k]) => k), sweeps.map(([, k]) => k)));
  }
  const vscans = [...portsPerDst.entries()].filter(([, v]) => v.size >= cfg.vscan_ports)
    .map(([k, v]) => [v.size, k]).sort(desc);
  if (vscans.length) {
    signals.push(sig("structure", "vertical_scan", 3,
      "Vertical port scan: " + vscans.slice(0, 3).map(([c, k]) => `${c} services on ${k}`).join(", "),
      vscans.map(([, k]) => k)));
  }
  const lateral = new Map();
  for (const e of edges) if (e.service in ADMIN_PORTS && e.internal) add(lateral, e.service, e.dst);
  let lateralHosts = new Set();
  for (const ds of lateral.values()) for (const d of ds) lateralHosts.add(d);
  if (hasHistory) {
    lateralHosts = new Set([...lateralHosts].filter((d) =>
      !Object.keys(ADMIN_PORTS).some((sv) => prof.peer_services.has(`${d}|${sv}`))));
  }
  if (lateralHosts.size >= cfg.lateral_hosts) {
    const used = sortedStr([...lateral.entries()].filter(([, ds]) => [...ds].some((d) => lateralHosts.has(d))).map(([sv]) => sv));
    const names = sortedStr(new Set(used.map((sv) => ADMIN_PORTS[sv])));
    signals.push(sig("structure", "lateral_admin_fanout", 3,
      `Lateral admin-protocol fan-out (${names.join("/")}) to ${lateralHosts.size} internal hosts`, names, used));
  }
  if (n >= 10 && blocked / n >= cfg.deny_ratio) {
    signals.push(sig("structure", "high_deny_ratio", 2,
      `High blocked-connection ratio: ${blocked}/${n} (${pyFixed((100 * blocked) / n, 0)}%)`));
  }
  const uploads = [];
  for (const d of sortedStr(dsts)) {
    const [snt, rcv] = bytesPerDst.get(d);
    if (!internalOf.get(d) && snt >= cfg.upload_bytes && snt >= cfg.upload_ratio * Math.max(rcv, 1)) {
      uploads.push(`${fmtBytes(snt)} to ${d}`);
    }
  }
  if (uploads.length) {
    signals.push(sig("structure", "large_upload", 3, `Lopsided outbound transfer: ${shortList(uploads, 3)}`, uploads));
  }

  // Python list.sort is stable; so is Array.prototype.sort.
  signals.sort((a, b) => b.severity - a.severity);

  // ------------------------------------------------------------------- text
  const key = signals.filter((s) => s.kind !== "new_host").map((s) => s.text).join(" | ") || "None";
  const svcTxt = topServices.slice(0, 8).map(([k, v]) => `${k} x${v}`).join(", ");
  const summary =
    `Host ${agg.entity} active from ${utcMinute(agg.start)} for ${pyFixed(agg.end - agg.start, 0)}s. ` +
    `${n} flows to ${dsts.length} peers (${internalDsts.length} internal, ${features.external_peers} external), ` +
    `${svcCount.size} services: ${svcTxt}. ` +
    `Blocked ${blocked}. Mean gap ${pyFixed(meanDelta, 2)}s. ` +
    `Sent ${fmtBytes(sent)}, received ${fmtBytes(rcvd)}.`;
  const text = `Key Signals: ${key}. Session Summary: ${summary}`;

  // ----------------------------------------------------------------- tokens
  const tokens = new Map();
  const bump = (k, w) => tokens.set(k, (tokens.get(k) || 0) + w);
  for (const s of signals) {
    const w = SEVERITY_WEIGHT[s.severity];
    bump(`sig:${s.kind}`, w);
    bump(`pillar:${s.pillar}`, w / 2);
    for (const tag of s.tags.slice(0, 10)) bump(`sig:${s.kind}:${tag}`, w / 2);
  }
  for (const [svc, c] of topServices) {
    const side = [...dstsPerSvc.get(svc)].some((d) => internalOf.get(d)) ? "int" : "ext";
    bump(`svc:${svc}`, 1 + Math.log1p(c));
    bump(`svc:${svc}:${side}`, 0.5 + 0.5 * Math.log1p(dstsPerSvc.get(svc).size));
  }
  for (const d of sortedStr(dsts)) bump(`peer:${d}`, 0.15);
  bump(`b:flows:${bucket(n)}`, 1);
  bump(`b:peers:${bucket(dsts.length)}`, 1);
  bump(`b:intpeers:${bucket(internalDsts.length)}`, 1);
  bump(`b:deny:${bucket(blocked)}`, 1);
  bump(`b:burst:${bucket(burst)}`, 1);
  bump(`b:sent:${bucket(sent / 1e5)}`, 0.5);

  return {
    session_id: agg.session_id, entity: agg.entity, start: agg.start, end: agg.end,
    features, signals, text, tokens: Object.fromEntries(tokens),
  };
}
