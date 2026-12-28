// The Network graph's filter: which nodes and edges of a laid-out graph stay shown. Pure, so it is unit-tested; the view
// applies the result as sigma.js states (isHidden), so the layout and the camera stay as they are.
//
// The rules, as the guide states them:
// - a session is shown when its kind (Normal, OUTLIER, CLUSTER) is ticked and, when a connection filter is set, at least
//   one of its connections passes it;
// - a connection (session to peer) passes when its peer is of a ticked kind (internal, external), is listed by threat
//   intel when "Listed only" is ticked, has at least the minimum flows, and carries the service typed (if any);
// - a peer is shown when at least one of its connections is shown; a source IP when at least one of its sessions is;
// - a source IP's link to a session follows the session; a "same cluster" link is shown when both its sessions are.

/** The filter shown when the graph opens: everything passes. */
export const GRAPH_FILTER_DEFAULT = Object.freeze({
  normal: true, outlier: true, cluster: true, internal: true, external: true, listedOnly: false, minFlows: 1, service: "",
});

/** The session's kind as the graph draws it (charts.jsx kindOf): CLUSTER over OUTLIER over normal. */
export const sessionKind = (types) => (types?.includes("CLUSTER") ? "CLUSTER" : types?.includes("OUTLIER") ? "OUTLIER" : "normal");

/** The minimum flows as typed: a whole number of at least 1 (anything else counts as 1). */
export function minFlowsOf(text) {
  const n = Math.floor(Number(text));
  return Number.isFinite(n) && n > 1 ? n : 1;
}

/**
 * A service test from what was typed: "3389/tcp" matches that service ("3389/t", while it is typed, the services it
 * begins), "3389" that port with any protocol, "tcp" or "/udp" that protocol, and any other text a service containing it
 * (case ignored). Empty: null (no test).
 */
export function serviceTest(text) {
  const s = String(text ?? "").trim().toLowerCase();
  if (!s) return null;
  if (/^\d+$/.test(s)) return (sv) => String(sv).toLowerCase().split("/")[0] === s;
  if (/^\d+\/[a-z0-9-]*$/.test(s)) return (sv) => String(sv).toLowerCase().startsWith(s);
  const proto = s.replace(/^\//, "");
  if (/^(tcp|udp|icmp|icmp6|sctp|gre|esp|ah)$/.test(proto)) return (sv) => String(sv).toLowerCase().split("/")[1] === proto;
  return (sv) => String(sv).toLowerCase().includes(s);
}

/** True when a connection filter is set (one that can hide a session for want of a connection). */
export function hasConnectionFilter(f) {
  return !f.internal || !f.external || !!f.listedOnly || minFlowsOf(f.minFlows) > 1 || !!String(f.service ?? "").trim();
}

/** True when the filter differs from the default (anything at all hidden by it, or able to be). */
export function isFiltering(f) {
  return !f.normal || !f.outlier || !f.cluster || hasConnectionFilter(f);
}

/**
 * Which nodes and edges stay shown. data: the worker's graph {nodes: [{key, kind, types?, internal?, listed?}], edges:
 * [{source, target, kind, flows?, services?}]}; f: the filter. Returns {nodes: Set of shown node keys, edges: Set of the
 * shown edges' indices in data.edges, counts: {host, session, peer: [shown, total]}}.
 */
export function applyGraphFilter(data, f = GRAPH_FILTER_DEFAULT) {
  const byKey = new Map(data.nodes.map((n) => [n.key, n]));
  const kindOk = { normal: !!f.normal, OUTLIER: !!f.outlier, CLUSTER: !!f.cluster };
  const minFlows = minFlowsOf(f.minFlows);
  const svc = serviceTest(f.service);
  const connFilter = hasConnectionFilter(f);
  const peerOk = (p) => p && (p.internal ? f.internal : f.external) && (!f.listedOnly || !!p.listed);
  const connOk = (e, peer) => peerOk(peer) && (e.flows ?? 0) >= minFlows && (!svc || (e.services || []).some(svc));

  // sessions of a ticked kind, then the connections that pass among theirs
  const sessionKindOk = new Set();
  for (const n of data.nodes) if (n.kind === "session" && kindOk[sessionKind(n.types)]) sessionKindOk.add(n.key);
  const shownEdges = new Set(), withConn = new Set(), shownPeers = new Set();
  data.edges.forEach((e, i) => {
    if (e.kind !== "flow") return;
    const s = byKey.get(e.source)?.kind === "session" ? e.source : e.target;
    const p = s === e.source ? e.target : e.source;
    if (!sessionKindOk.has(s) || !connOk(e, byKey.get(p))) return;
    shownEdges.add(i); withConn.add(s); shownPeers.add(p);
  });
  const shownSessions = connFilter ? new Set([...sessionKindOk].filter((s) => withConn.has(s))) : sessionKindOk;
  const shownHosts = new Set();
  data.edges.forEach((e, i) => {
    if (e.kind === "owns") {
      const s = byKey.get(e.source)?.kind === "session" ? e.source : e.target;
      const h = s === e.source ? e.target : e.source;
      if (shownSessions.has(s)) { shownEdges.add(i); shownHosts.add(h); }
    } else if (e.kind === "similar") {
      if (shownSessions.has(e.source) && shownSessions.has(e.target)) shownEdges.add(i);
    }
  });
  const nodes = new Set([...shownHosts, ...shownSessions, ...shownPeers]);
  const total = { host: 0, session: 0, peer: 0 };
  for (const n of data.nodes) if (n.kind in total) total[n.kind]++;
  return {
    nodes, edges: shownEdges,
    counts: { host: [shownHosts.size, total.host], session: [shownSessions.size, total.session], peer: [shownPeers.size, total.peer] },
  };
}

/** The filter in words, for the status line and the saved image's caption ("" when nothing is filtered). */
export function filterSummary(f) {
  if (!isFiltering(f)) return "";
  const parts = [];
  const kinds = [f.normal && "Normal", f.outlier && "OUTLIER", f.cluster && "CLUSTER"].filter(Boolean);
  if (kinds.length < 3) parts.push(kinds.length ? `sessions: ${kinds.join(", ")}` : "sessions: none");
  const peers = [f.internal && "internal", f.external && "external"].filter(Boolean);
  if (peers.length < 2) parts.push(peers.length ? `peers: ${peers[0]}` : "peers: none");
  if (f.listedOnly) parts.push("listed by threat intel only");
  if (minFlowsOf(f.minFlows) > 1) parts.push(`at least ${minFlowsOf(f.minFlows)} flows`);
  if (String(f.service ?? "").trim()) parts.push(`service ${String(f.service).trim()}`);
  return parts.join(" · ");
}
