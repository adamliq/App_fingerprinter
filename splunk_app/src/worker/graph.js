// Host -> Session -> Peer graph data for the network view, built in the worker
// from the last detection run. Layouts are computed here too so the page only
// renders (sigma.js / WebGL) and stays responsive.
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import noverlap from "graphology-layout-noverlap";

const sessionKey = (sid) => `s:${sid}`;
const hostKey = (h) => `h:${h}`;
const peerKey = (p) => `p:${p}`;

/**
 * run: {results: [{session_id, entity, nn_score, types, cluster, signals}], anomalies, clusters}
 * aggs: Map(session id -> SessionAgg)
 * opts: {scope: "anomalies"|"all"|"entity"|"entities", entity, entities (scope "entities": at most ENTITIES_MAX source IPs,
 * the first ones by the list's order), maxSessions, peerPopularity(dst) -> int, minFlows, listedOf(address) -> {label, key}
 * or null: an address listed by threat intel with a usable permitted or attempted match, whose node gets listed: true and
 * listed_by "{label} {key}", the key once (the ring, spec 2.9)}
 */
export const ENTITIES_MAX = 50;
export function buildGraph(run, aggs, opts = {}) {
  const { scope = "anomalies", entity = null, entities = null, maxSessions = 3000, peerPopularity = null, minFlows = 1,
          includeSimilarity = true, listedOf = null } = opts;
  let picked = run.results;
  if (scope === "anomalies") {
    const hosts = new Set(run.results.filter((r) => r.types.length).map((r) => r.entity));
    picked = run.results.filter((r) => hosts.has(r.entity)); // anomalous hosts with their normal sessions for contrast
  } else if (scope === "entity" && entity) {
    picked = run.results.filter((r) => r.entity === entity);
  } else if (scope === "entities") {
    const want = new Set((Array.isArray(entities) ? entities : []).filter((x) => typeof x === "string").slice(0, ENTITIES_MAX));
    picked = run.results.filter((r) => want.has(r.entity));
  }
  const dropped = Math.max(0, picked.length - maxSessions);
  if (dropped) {
    // keep anomalies first, then the least typical sessions
    picked = [...picked].sort((a, b) => (b.types.length - a.types.length) || (a.nn_score - b.nn_score)).slice(0, maxSessions);
  }
  const nodes = new Map(), edges = [];
  const addNode = (key, attrs) => { if (!nodes.has(key)) nodes.set(key, { key, ...attrs }); return nodes.get(key); };
  for (const r of picked) {
    const agg = aggs.get(r.session_id);
    if (!agg) continue;
    const h = addNode(hostKey(r.entity), { kind: "host", label: r.entity, entity: r.entity, sessions: 0, anomalous: false });
    h.sessions++;
    if (r.types.length) h.anomalous = true;
    addNode(sessionKey(r.session_id), {
      kind: "session", label: r.session_id.split("@")[1] || r.session_id, session_id: r.session_id, entity: r.entity,
      nn_score: r.nn_score, types: r.types, cluster: r.cluster, signals: r.signals, flows: agg.flows,
    });
    edges.push({ source: hostKey(r.entity), target: sessionKey(r.session_id), kind: "owns", weight: 1 });
    const perPeer = new Map();
    for (const e of agg.edges) {
      if (e.flows < minFlows) continue;
      let p = perPeer.get(e.dst);
      if (!p) { p = { flows: 0, blocked: 0, bytes: 0, services: [], internal: e.internal }; perPeer.set(e.dst, p); }
      p.flows += e.flows; p.blocked += e.blocked; p.bytes += e.sent + e.rcvd; p.services.push(e.service);
    }
    for (const [dst, p] of perPeer) {
      const node = addNode(peerKey(dst), { kind: "peer", label: dst, ip: dst, internal: p.internal, fanIn: 0,
                                           popularity: peerPopularity ? peerPopularity(dst) : null });
      node.fanIn++;
      edges.push({ source: sessionKey(r.session_id), target: peerKey(dst), kind: "flow", flows: p.flows,
                   blocked: p.blocked, bytes: p.bytes, services: p.services.slice(0, 12), weight: Math.log10(10 + p.flows) });
    }
  }
  if (includeSimilarity) {
    // cluster members are linked to each other so automation across hosts is visible
    const byCluster = new Map();
    for (const r of picked) if (r.cluster) { if (!byCluster.has(r.cluster)) byCluster.set(r.cluster, []); byCluster.get(r.cluster).push(r.session_id); }
    for (const [cid, sids] of byCluster) {
      for (let i = 0; i < sids.length; i++) for (let j = i + 1; j < sids.length; j++) {
        edges.push({ source: sessionKey(sids[i]), target: sessionKey(sids[j]), kind: "similar", cluster: cid, weight: 2 });
      }
    }
  }
  if (listedOf) {
    for (const n of nodes.values()) {
      if (n.kind === "session") continue;
      const l = listedOf(n.kind === "host" ? n.entity : n.ip);
      // (a typed entry's label already names its key: "your list (feed-b)")
      if (l) { n.listed = true; n.listed_by = l.key && !String(l.label || "").includes(`(${l.key})`) ? [l.label, l.key].filter(Boolean).join(" ") : l.label || ""; }
    }
  }
  return { nodes: [...nodes.values()], edges, dropped, sessions: picked.length };
}

/** Deterministic tripartite layout: hosts | sessions | peers in columns. */
export function columnsLayout(data) {
  const cols = { host: [], session: [], peer: [] };
  for (const n of data.nodes) cols[n.kind].push(n);
  // order sessions by host, peers by first session that touches them, hosts by name
  cols.host.sort((a, b) => (a.label < b.label ? -1 : 1));
  const hostRank = new Map(cols.host.map((h, i) => [h.entity, i]));
  cols.session.sort((a, b) => hostRank.get(a.entity) - hostRank.get(b.entity) || (a.label < b.label ? -1 : 1));
  const sessRank = new Map(cols.session.map((s, i) => [`s:${s.session_id}`, i]));
  const peerRank = new Map();
  for (const e of data.edges) if (e.kind === "flow") {
    const r = sessRank.get(e.source);
    if (!peerRank.has(e.target) || r < peerRank.get(e.target)) peerRank.set(e.target, r);
  }
  cols.peer.sort((a, b) => (peerRank.get(a.key) ?? 0) - (peerRank.get(b.key) ?? 0) || (a.label < b.label ? -1 : 1));
  const pos = {};
  const H = Math.max(cols.host.length, cols.session.length, cols.peer.length, 1);
  ["host", "session", "peer"].forEach((k, ci) => {
    const arr = cols[k];
    arr.forEach((n, i) => { pos[n.key] = [ci * H * 0.6, -((i + 0.5) * H) / arr.length]; });
  });
  return pos;
}

/** ForceAtlas2 + noverlap layout. */
export function forceLayout(data, { iterations = 300, onProgress } = {}) {
  const g = new Graph({ type: "undirected", multi: true });
  const cols = { host: 0, session: 1, peer: 2 };
  let i = 0;
  for (const n of data.nodes) {
    const a = (2 * Math.PI * i++) / Math.max(1, data.nodes.length);
    const r = 10 + cols[n.kind] * 20;
    g.addNode(n.key, { x: r * Math.cos(a), y: r * Math.sin(a), size: n.kind === "host" ? 6 : n.kind === "session" ? 4 : 2 });
  }
  for (const e of data.edges) if (g.hasNode(e.source) && g.hasNode(e.target)) g.addEdge(e.source, e.target, { weight: e.weight || 1 });
  const settings = { ...forceAtlas2.inferSettings(g), barnesHutOptimize: g.order > 1500, gravity: 1.5, scalingRatio: 6 };
  for (let it = 0; it < iterations; it += 50) {
    forceAtlas2.assign(g, { iterations: Math.min(50, iterations - it), settings, getEdgeWeight: "weight" });
    onProgress?.(it + 50, iterations, "ForceAtlas2");
  }
  if (g.order <= 5000) noverlap.assign(g, { maxIterations: 60, settings: { margin: 1, ratio: 1.2 } });
  const pos = {};
  g.forEachNode((k, a) => { pos[k] = [a.x, a.y]; });
  return pos;
}
