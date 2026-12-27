// Signal-first session fingerprints - a line-by-line port of fortiprint/fingerprint.py.
// Any change here must be mirrored in Python; tests/test_js_parity.py enforces it.
import { ADMIN_PORTS, AUTH_SERVICES } from "./config.js";
import { NetClassifier, ipv4Int, subnetOf } from "./net.js";
import { isOk } from "./aggregate.js";
import { fmtBytes, pyFixed, pyRound, shortList, utcMinute } from "./pyfmt.js";

const SWEEP_EXEMPT = new Set(["53/udp", "443/tcp", "80/tcp", "123/udp"]);
const SEVERITY_WEIGHT = { 1: 2.0, 2: 4.0, 3: 6.0 };
const IRREGULAR_CV = 0.5; // an edge whose interval CV is at least this has irregular timing
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const sortedStr = (it) => [...it].sort(cmp);

function bucket(x) {
  if (x <= 0) return "0";
  return String(Math.floor(Math.log2(x + 1)));
}

const sig = (pillar, kind, severity, text, details = [], tags = []) => ({ pillar, kind, severity, text, details, tags });

/** tcp | udp | icmp | other, from a service key such as "445/tcp" or "icmp". */
function protoOf(svc) {
  if (svc === "icmp" || svc === "icmp6") return "icmp";
  const i = svc.indexOf("/");
  const p = i >= 0 ? svc.slice(i + 1) : "";
  return p === "tcp" || p === "udp" ? p : "other";
}

const r3 = (x) => (x === null || x === undefined ? null : pyRound(x, 3));
const maxOr0 = (xs) => xs.reduce((m, x) => (x > m ? x : m), 0);

// one classifier per internal_nets list (it caches its answers), for classifying sources
const NETS = new Map();
function netsFor(cfg) {
  const key = JSON.stringify(cfg.internal_nets);
  let nc = NETS.get(key);
  if (!nc) {
    if (NETS.size >= 8) NETS.clear();
    nc = new NetClassifier(cfg.internal_nets);
    NETS.set(key, nc);
  }
  return nc;
}

/** Flows, destinations, blocked flows and bytes of a group of edges. */
function split(es) {
  let flows = 0, blocked = 0, snt = 0, rcv = 0, zero = 0;
  const peers = new Set();
  for (const e of es) {
    flows += e.flows; blocked += e.blocked; snt += e.sent; rcv += e.rcvd; peers.add(e.dst);
    if (e.sent > 0 && e.rcvd === 0) zero++;
  }
  return { flows, peers: peers.size, blocked, sent: snt, rcvd: rcv,
           sent_rcvd_ratio: rcv === 0 ? null : pyRound(snt / rcv, 3), zero_rcvd_edges: zero };
}

/** Share of consecutive pairs that step by exactly one; null with fewer than 3 values. */
function seqShare(xs) {
  if (xs.length < 3) return null;
  let k = 0;
  for (let i = 1; i < xs.length; i++) if (xs[i] - xs[i - 1] === 1) k++;
  return pyRound(k / (xs.length - 1), 3);
}

export function fingerprintAgg(agg, profiles, cfg) {
  const edges = agg.edges;
  const n = agg.flows;
  const prof = profiles.get(agg.entity);
  const hasHistory = prof !== null && prof.sessions >= cfg.min_history;

  // ---------------------------------------------------------------- features
  const svcCount = new Map(), svcBytes = new Map(), dstsPerSvc = new Map(), portsPerDst = new Map();
  const flowsPerDst = new Map(), bytesPerDst = new Map(), okPerDst = new Map(), internalOf = new Map();
  const add = (m, k, v) => { if (!m.has(k)) m.set(k, new Set()); m.get(k).add(v); };
  for (const e of edges) {
    svcCount.set(e.service, (svcCount.get(e.service) || 0) + e.flows);
    svcBytes.set(e.service, (svcBytes.get(e.service) || 0) + e.sent + e.rcvd);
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
  const span = agg.end - agg.start;
  const meanDelta = n > 1 ? span / (n - 1) : 0;
  const topServices = [...svcCount.entries()].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]));
  const burst = agg.burst;

  const features = {
    flows: n, flows_after_window: agg.truncated,
    // counted only to the end of a search slice: a lower bound (display and evidence quality only)
    ...(agg.truncated_open === true ? { flows_after_window_partial: true } : {}),
    distinct_peers: dsts.length,
    internal_peers: internalDsts.length, external_peers: dsts.length - internalDsts.length,
    distinct_services: svcCount.size, blocked_flows: blocked,
    deny_ratio: n ? pyRound(blocked / n, 3) : 0, mean_delta_s: pyRound(meanDelta, 3),
    max_distinct_peers_per_burst: burst, bytes_sent: sent, bytes_rcvd: rcvd,
    duration_s: pyRound(span, 1), top_services: topServices.slice(0, 8),
    host_history_sessions: prof ? prof.sessions : 0,
  };

  // Rates, fan-out, shares and splits (not tokens: they never change the vector).
  // One record per closed session or blocked attempt, so a rate is not an attempt rate.
  features.record_rate_span_per_min = span > 0 ? pyRound((60 * n) / span, 3) : null;
  features.record_rate_window_per_min = cfg.window > 0 ? pyRound((60 * n) / cfg.window, 3) : null;
  const tcpPerDst = new Map(), udpPerDst = new Map();
  for (const e of edges) {
    const p = protoOf(e.service);
    if (p === "tcp") add(tcpPerDst, e.dst, e.service);
    else if (p === "udp") add(udpPerDst, e.dst, e.service);
  }
  // the framework's port fan-out: tcp and udp ports only (ICMP and portless protocols have none)
  features.max_tcp_ports_per_dst = maxOr0([...tcpPerDst.values()].map((v) => v.size));
  features.max_udp_ports_per_dst = maxOr0([...udpPerDst.values()].map((v) => v.size));
  features.max_services_per_dst = maxOr0([...portsPerDst.values()].map((v) => v.size));
  features.max_dsts_per_service = maxOr0([...dstsPerSvc.entries()].filter(([k]) => !SWEEP_EXEMPT.has(k)).map(([, v]) => v.size));
  features.distinct_pairs = edges.length;
  features.top_dst_flow_share = n && edges.length ? pyRound(maxOr0([...flowsPerDst.values()]) / n, 3) : null;
  features.top_service_flow_share = n && edges.length ? pyRound(topServices[0][1] / n, 3) : null;
  const totalBytes = sent + rcvd;
  features.top_dst_byte_share = totalBytes > 0 ? pyRound(maxOr0([...bytesPerDst.values()].map(([a, b]) => a + b)) / totalBytes, 3) : null;
  features.top_service_byte_share = totalBytes > 0 ? pyRound(maxOr0([...svcBytes.values()]) / totalBytes, 3) : null;
  const srcInternal = netsFor(cfg).isInternal(agg.entity);
  features.by_direction = {
    east_west: split(edges.filter((e) => srcInternal && e.internal)),
    outbound: split(edges.filter((e) => srcInternal && !e.internal)),
    inbound: split(edges.filter((e) => !srcInternal && e.internal)),
    transit: split(edges.filter((e) => !srcInternal && !e.internal)),
  };
  features.by_protocol = Object.fromEntries(["tcp", "udp", "icmp", "other"]
    .map((p) => [p, split(edges.filter((e) => protoOf(e.service) === p))]));
  features.retry_flows = edges.reduce((a, e) => a + (e.blocked > 0 && e.flows >= 2 ? e.flows - 1 : 0), 0);
  features.fully_blocked_edges = edges.filter((e) => e.blocked === e.flows).length;
  // timing is only used on edges with enough intervals; the CV is null when the mean interval is 0
  const hasCv = (e) => e.iv_cv !== null && e.iv_cv !== undefined;
  const timed = edges.filter((e) => e.flows - 1 >= cfg.min_timing_intervals);
  const regular = timed.filter((e) => e.iv_mean >= 5 && hasCv(e) && e.iv_cv <= cfg.beacon_max_cv);
  features.regular_edges = regular.length;
  features.irregular_edges = timed.filter((e) => hasCv(e) && e.iv_cv >= IRREGULAR_CV).length;
  features.regular_retry_edges = regular.filter((e) => e.blocked === e.flows && e.flows >= cfg.retry_min_flows).length;
  features.edge_timing = [...timed].sort((a, b) => b.flows - a.flows || cmp(a.dst, b.dst) || cmp(a.service, b.service))
    .slice(0, 5).map((e) => ({ dst: e.dst, service: e.service, n: e.flows - 1, every_s: pyRound(e.iv_mean, 3), cv: r3(e.iv_cv) }));
  // First-contact order (edges are ordered by first, dst, service). With whole-second
  // timestamps, order within a tie is by address string: see first_contact_ties.
  const order = [...new Set(edges.map((e) => e.dst))];
  features.seq_dst_share = seqShare(order.map(ipv4Int).filter((x) => x !== null));
  const ports = [];
  const seenPorts = new Set();
  for (const e of edges) {
    if (protoOf(e.service) === "tcp" || protoOf(e.service) === "udp") {
      const ps = e.service.slice(0, e.service.indexOf("/"));
      if (/^[0-9]+$/.test(ps) && !seenPorts.has(Number(ps))) { seenPorts.add(Number(ps)); ports.push(Number(ps)); }
    }
  }
  features.seq_port_share = seqShare(ports);
  let ties = 0;
  for (let i = 1; i < edges.length; i++) if (edges[i].first === edges[i - 1].first) ties++;
  features.first_contact_ties = ties;
  const serviceOrder = [];
  const seenSvc = new Set();
  for (const e of edges) {
    if (!seenSvc.has(e.service) && serviceOrder.length < 10) {
      seenSvc.add(e.service);
      serviceOrder.push([e.service, pyRound(e.first - agg.start, 3)]);
    }
  }
  features.service_order = serviceOrder;
  const byNet = new Map();
  for (const d of internalDsts) add(byNet, subnetOf(d), d);
  features.subnet_coverage = [...byNet.entries()].sort((a, b) => b[1].size - a[1].size || cmp(a[0], b[0])).slice(0, 3)
    .map(([net, ds]) => {
      const v4 = [...ds].map(ipv4Int).filter((x) => x !== null);
      const known = profiles.subnetKnownCount(net);
      const knownTargeted = [...ds].filter((d) => profiles.hasPeer(d)).length;
      return {
        subnet: net, dsts: ds.size,
        of_254: v4.length ? pyRound(v4.filter((x) => x % 256 >= 1 && x % 256 <= 254).length / 254, 3) : null,
        known, known_targeted: knownTargeted,
        of_known: known === 0 ? null : pyRound(knownTargeted / known, 3),
        unknown_targeted: ds.size - knownTargeted,
      };
    });
  // what was first contacted after the first fully blocked connection (not proof of adaptation)
  const fullyBlocked = edges.filter((e) => e.blocked === e.flows);
  if (fullyBlocked.length) {
    const minFirst = (es) => es.reduce((m, e) => (e.first < m ? e.first : m), Infinity); // no spread: sessions can have 100k edges
    const td = minFirst(fullyBlocked);
    const before = new Set(edges.filter((e) => e.first <= td).map((e) => e.service));
    const after = edges.filter((e) => e.first > td && !before.has(e.service));
    features.after_block = {
      first_block_s: pyRound(td - agg.start, 3),
      new_services_after: new Set(after.map((e) => e.service)).size,
      first_change_s: after.length ? pyRound(minFirst(after) - td, 3) : null,
    };
  } else {
    features.after_block = null;
  }
  features.max_auth_allowed_flows = maxOr0(edges.filter((e) => Object.hasOwn(AUTH_SERVICES, e.service)).map((e) => e.flows - e.blocked));
  // services per internal destination, web/DNS/NTP excluded (broad_discovery)
  const broadSvcs = new Map();
  for (const e of edges) if (e.internal && !SWEEP_EXEMPT.has(e.service)) add(broadSvcs, e.dst, e.service);
  const broad = sortedStr([...broadSvcs.entries()].filter(([, sv]) => sv.size >= cfg.broad_services).map(([d]) => d));
  features.broad_hosts_count = broad.length;

  const signals = [];
  // this host has used an admin port to d before
  const knownAdmin = (d) => hasHistory && Object.keys(ADMIN_PORTS).some((sv) => prof.peer_services.has(`${d}|${sv}`));

  // ---------------------------------------------------------------- NOVELTY
  if (!hasHistory) {
    signals.push(sig("novelty", "new_host", 1,
      `Host has little or no history (${features.host_history_sessions} prior sessions)`));
  } else {
    const okEdges = edges.filter(isOk);
    const novelSvcs = sortedStr(new Set(okEdges.map((e) => e.service).filter((s) => !prof.services.has(s))));
    if (novelSvcs.length) {
      const sev = novelSvcs.some((s) => Object.hasOwn(ADMIN_PORTS, s)) ? 3 : 2;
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
    isOk(e) // a blocked edge repeating is a retry (persistent_retry), not a beacon
    && e.flows >= cfg.beacon_min_flows && e.iv_mean >= 5
    && hasCv(e) && e.iv_cv <= cfg.beacon_max_cv
    && !(prof !== null && prof.peers.has(e.dst)))
    .sort((a, b) => cmp(a.dst, b.dst) || cmp(a.service, b.service));
  if (beaconEdges.length) {
    const beacons = beaconEdges.map((e) =>
      `${e.dst} ${e.service} every ${pyFixed(e.iv_mean, 0)}s (cv ${pyFixed(e.iv_cv, 2)} over ${e.flows - 1} intervals)`);
    signals.push(sig("pace", "periodic_beacon", 3,
      `Metronomic periodic connections: ${shortList(beacons, 3)}`, beacons,
      sortedStr(new Set(beaconEdges.map((e) => e.service)))));
  }
  const retryEdges = edges.filter((e) => e.blocked === e.flows && e.flows >= cfg.retry_min_flows)
    .sort((a, b) => cmp(a.dst, b.dst) || cmp(a.service, b.service));
  if (retryEdges.length) {
    const retries = retryEdges.map((e) => (hasCv(e)
      ? `${e.dst} ${e.service}: ${e.flows} blocked attempts every ${pyFixed(e.iv_mean, 0)}s (cv ${pyFixed(e.iv_cv, 2)} over ${e.flows - 1} intervals)`
      : `${e.dst} ${e.service}: ${e.flows} blocked attempts`));
    signals.push(sig("pace", "persistent_retry", 1,
      `Repeated blocked attempts: ${shortList(retries, 3)}`, retries,
      sortedStr(new Set(retryEdges.map((e) => e.service)))));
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
    // every service on the destination, ICMP and portless ones included (see max_tcp_ports_per_dst)
    signals.push(sig("structure", "vertical_scan", 3,
      "Vertical scan: " + vscans.slice(0, 3).map(([c, k]) => `${c} services (port/protocol) on ${k}`).join(", "),
      vscans.map(([, k]) => k)));
  }
  const swept = new Set(sweeps.map(([, k]) => k));
  const vscanned = new Set(vscans.map(([, k]) => k));
  let broadSet = new Set();
  if (!sweeps.length && !vscans.length && broad.length >= cfg.broad_hosts) {
    broadSet = new Set(broad);
    const svcs = sortedStr(new Set(broad.flatMap((d) => [...broadSvcs.get(d)])));
    const pairs = broad.reduce((a, d) => a + broadSvcs.get(d).size, 0);
    signals.push(sig("structure", "broad_discovery", 3,
      `Broad discovery: ${broad.length} internal hosts each contacted on ${cfg.broad_services} `
      + `or more services (${pairs} host/service pairs, ${svcs.length} services)`, svcs, svcs));
  }
  const scanEdge = (e) => swept.has(e.service) || vscanned.has(e.dst) || broadSet.has(e.dst);

  // permitted admin-port use; a scan's single permitted probe of a destination is not counted
  const lateral = new Map();
  for (const e of edges) {
    if (Object.hasOwn(ADMIN_PORTS, e.service) && e.internal && isOk(e) && (!scanEdge(e) || e.flows - e.blocked >= 2)) add(lateral, e.service, e.dst);
  }
  const lateralHosts = new Set();
  for (const ds of lateral.values()) for (const d of ds) if (!knownAdmin(d)) lateralHosts.add(d);
  if (lateralHosts.size >= cfg.lateral_hosts) {
    const used = sortedStr([...lateral.entries()].filter(([, ds]) => [...ds].some((d) => lateralHosts.has(d))).map(([sv]) => sv));
    const names = sortedStr(new Set(used.map((sv) => ADMIN_PORTS[sv])));
    signals.push(sig("structure", "lateral_admin_fanout", 3,
      `Permitted admin-port fan-out (${names.join("/")} ports) to ${lateralHosts.size} internal hosts`, names, used));
  }
  // blocked admin-port attempts that no scan signal and no permitted admin use explains
  const okAdmin = new Set(edges.filter((e) => Object.hasOwn(ADMIN_PORTS, e.service) && e.internal && isOk(e)).map((e) => e.dst));
  const blockedAdminEdges = edges.filter((e) =>
    Object.hasOwn(ADMIN_PORTS, e.service) && e.internal && !isOk(e) && !swept.has(e.service)
    && !vscanned.has(e.dst) && !broadSet.has(e.dst) && !okAdmin.has(e.dst));
  const blockedAdmin = new Map();
  for (const e of blockedAdminEdges) add(blockedAdmin, e.service, e.dst);
  const blockedAdminHosts = new Set();
  for (const ds of blockedAdmin.values()) for (const d of ds) if (!knownAdmin(d)) blockedAdminHosts.add(d);
  const blockedAdminFired = blockedAdminHosts.size >= cfg.lateral_hosts;
  if (blockedAdminFired) {
    const used = sortedStr([...blockedAdmin.entries()].filter(([, ds]) => [...ds].some((d) => blockedAdminHosts.has(d))).map(([sv]) => sv));
    const names = sortedStr(new Set(used.map((sv) => ADMIN_PORTS[sv])));
    signals.push(sig("structure", "blocked_admin_fanout", 1,
      `Blocked admin-port attempts (${names.join("/")} ports) to ${blockedAdminHosts.size} internal hosts`, names, used));
  }
  if (hasHistory) {
    const allowed = (e) => e.flows - e.blocked;
    const auth = edges.filter((e) => Object.hasOwn(AUTH_SERVICES, e.service) && allowed(e) >= cfg.auth_repeat_flows
      && !prof.peer_services.has(`${e.dst}|${e.service}`))
      .sort((a, b) => allowed(b) - allowed(a) || cmp(a.dst, b.dst) || cmp(a.service, b.service));
    if (auth.length) {
      const items = auth.map((e) => `${e.dst} ${e.service} x${allowed(e)}`);
      signals.push(sig("structure", "auth_service_repeat", 2,
        `Repeated permitted connections to authentication ports: ${shortList(items, 3)}`, items,
        sortedStr(new Set(auth.map((e) => e.service)))));
    }
  }
  // the blocked ratio of what the signals above do not already explain (no stacking)
  const pairKey = (e) => `${e.dst}\u0000${e.service}`;
  const explained = new Set(edges.filter((e) => swept.has(e.service) || vscanned.has(e.dst)
    || (e.internal && !SWEEP_EXEMPT.has(e.service) && broadSet.has(e.dst))).map(pairKey));
  if (blockedAdminFired) for (const e of blockedAdminEdges) if (blockedAdminHosts.has(e.dst)) explained.add(pairKey(e));
  for (const e of retryEdges) explained.add(pairKey(e));
  let rn = n, rb = blocked;
  for (const e of edges) if (explained.has(pairKey(e))) { rn -= e.flows; rb -= e.blocked; }
  if (rn >= 10 && rb / rn >= cfg.deny_ratio) {
    const lead = explained.size ? "High blocked-connection ratio on edges not explained by other signals" : "High blocked-connection ratio";
    signals.push(sig("structure", "high_deny_ratio", 2, `${lead}: ${rb}/${rn} (${pyFixed((100 * rb) / rn, 0)}%)`));
  }
  const uploads = [], uploadDsts = [];
  for (const d of sortedStr(dsts)) {
    const [snt, rcv] = bytesPerDst.get(d);
    if (!internalOf.get(d) && snt >= cfg.upload_bytes && snt >= cfg.upload_ratio * Math.max(rcv, 1)) {
      uploads.push(`${fmtBytes(snt)} to ${d}` + (rcv === 0 ? " (nothing received)" : ""));
      uploadDsts.push(d);
    }
  }
  if (uploads.length) {
    signals.push(sig("structure", "large_upload", 3, `Lopsided outbound transfer: ${shortList(uploads, 3)}`, uploads));
  }

  // admin ports new to this host with permitted use beyond a scan's single probe
  features.novel_admin_services = hasHistory
    ? sortedStr(new Set(edges.filter((e) => isOk(e) && Object.hasOwn(ADMIN_PORTS, e.service) && !prof.services.has(e.service)
      && (!scanEdge(e) || e.flows - e.blocked >= 2)).map((e) => e.service)))
    : [];
  features.external_beacon_dsts = sortedStr(new Set(beaconEdges.filter((e) => !e.internal).map((e) => e.dst)));
  // the large_upload rule's external destinations (sorted): set only when there are any, so every other session's
  // features stay as they were. A features key, not a token: vectors do not change.
  if (uploadDsts.length) features.upload_dsts = uploadDsts;

  // Python list.sort is stable; so is Array.prototype.sort.
  signals.sort((a, b) => b.severity - a.severity);

  // ------------------------------------------------------------------- text
  const key = signals.filter((s) => s.kind !== "new_host").map((s) => s.text).join(" | ") || "None";
  const svcTxt = topServices.slice(0, 8).map(([k, v]) => `${k} x${v}`).join(", ");
  const summary =
    `Host ${agg.entity} active from ${utcMinute(agg.start)} for ${pyFixed(span, 0)}s. ` +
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
