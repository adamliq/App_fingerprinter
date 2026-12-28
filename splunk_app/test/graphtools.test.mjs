// The Network graph's filter (graphfilter.js) and its saved image's sizes, file name and footer (graphexport.js): the parts
// that need no WebGL. The image itself is checked in Chromium (tools/graph_export_check.cjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  GRAPH_FILTER_DEFAULT, applyGraphFilter, serviceTest, minFlowsOf, hasConnectionFilter, isFiltering, filterSummary, sessionKind,
} from "../src/ui/graphfilter.js";
import { exportSize, exportFileName, footerLayout, gpuMaxSide, graphCaption, EXPORT_WIDTHS, EXPORT_DEFAULT_WIDTH } from "../src/ui/graphexport.js";

// two source IPs: h1 with a normal session (s1: an internal peer on 443/tcp, 3 flows; an external peer on 53/udp, 1 flow)
// and an OUTLIER session (s2: the listed external peer on 3389/tcp, 40 flows); h2 with a CLUSTER session (s3: the external
// peer on 53/udp, 2 flows) linked to... nothing; s2 and s3 share a cluster link for the test
const DATA = {
  nodes: [
    { key: "h:h1", kind: "host" }, { key: "h:h2", kind: "host" },
    { key: "s:1", kind: "session", types: [] },
    { key: "s:2", kind: "session", types: ["OUTLIER"] },
    { key: "s:3", kind: "session", types: ["CLUSTER", "OUTLIER"] },
    { key: "p:10.0.0.5", kind: "peer", internal: true },
    { key: "p:198.51.100.7", kind: "peer", internal: false },
    { key: "p:203.0.113.9", kind: "peer", internal: false, listed: true },
  ],
  edges: [
    { source: "h:h1", target: "s:1", kind: "owns" },
    { source: "h:h1", target: "s:2", kind: "owns" },
    { source: "h:h2", target: "s:3", kind: "owns" },
    { source: "s:1", target: "p:10.0.0.5", kind: "flow", flows: 3, services: ["443/tcp"] },
    { source: "s:1", target: "p:198.51.100.7", kind: "flow", flows: 1, services: ["53/udp"] },
    { source: "s:2", target: "p:203.0.113.9", kind: "flow", flows: 40, services: ["3389/tcp", "443/tcp"] },
    { source: "s:3", target: "p:198.51.100.7", kind: "flow", flows: 2, services: ["53/udp"] },
    { source: "s:2", target: "s:3", kind: "similar" },
  ],
};
const F = (over) => ({ ...GRAPH_FILTER_DEFAULT, ...over });
const keys = (r) => [...r.nodes].sort();
const edgeIdx = (r) => [...r.edges].sort((a, b) => a - b);

test("graph filter: by default everything is shown, and the counts are shown of total", () => {
  const r = applyGraphFilter(DATA);
  assert.equal(r.nodes.size, DATA.nodes.length);
  assert.deepEqual(edgeIdx(r), DATA.edges.map((_, i) => i));
  assert.deepEqual(r.counts, { host: [2, 2], session: [3, 3], peer: [3, 3] });
  assert.equal(isFiltering(GRAPH_FILTER_DEFAULT), false);
  assert.equal(filterSummary(GRAPH_FILTER_DEFAULT), "");
});

test("graph filter: session kinds hide their sessions, then the peers and source IPs left with nothing shown, and the links that lose an end", () => {
  // no normal sessions: s1 goes, its internal peer goes (only s1 reached it), the 53/udp peer stays (s3 reaches it)
  const r = applyGraphFilter(DATA, F({ normal: false }));
  assert.deepEqual(keys(r), ["h:h1", "h:h2", "p:198.51.100.7", "p:203.0.113.9", "s:2", "s:3"]);
  assert.deepEqual(edgeIdx(r), [1, 2, 5, 6, 7]);
  // CLUSTER off: s3 (CLUSTER and OUTLIER: drawn as CLUSTER) goes with h2 and the cluster link
  const c = applyGraphFilter(DATA, F({ cluster: false }));
  assert.ok(!c.nodes.has("s:3") && !c.nodes.has("h:h2") && !c.edges.has(7));
  assert.ok(c.nodes.has("s:2"), "OUTLIER sessions stay");
  // nothing ticked: nothing shown
  const none = applyGraphFilter(DATA, F({ normal: false, outlier: false, cluster: false }));
  assert.equal(none.nodes.size, 0);
  assert.deepEqual(none.counts, { host: [0, 2], session: [0, 3], peer: [0, 3] });
  assert.equal(sessionKind(["CLUSTER", "OUTLIER"]), "CLUSTER");
  assert.equal(sessionKind(["OUTLIER"]), "OUTLIER");
  assert.equal(sessionKind([]), "normal");
});

test("graph filter: a connection filter hides the connections that fail it and the sessions left without one", () => {
  // external peers only: s1 keeps its 53/udp connection; the internal peer goes
  const ext = applyGraphFilter(DATA, F({ internal: false }));
  assert.ok(!ext.nodes.has("p:10.0.0.5") && ext.nodes.has("s:1") && !ext.edges.has(3) && ext.edges.has(4));
  // internal only: s2 and s3 have no internal connection, so they go, with h2 and the cluster link
  const int = applyGraphFilter(DATA, F({ external: false }));
  assert.deepEqual(keys(int), ["h:h1", "p:10.0.0.5", "s:1"]);
  assert.deepEqual(edgeIdx(int), [0, 3]);
  // listed only: the OUTLIER session that reached the listed address, its source IP, the address
  const listed = applyGraphFilter(DATA, F({ listedOnly: true }));
  assert.deepEqual(keys(listed), ["h:h1", "p:203.0.113.9", "s:2"]);
  // at least 3 flows: s1's 443/tcp (3) and s2's (40); s3 (2 flows) goes
  const min = applyGraphFilter(DATA, F({ minFlows: "3" }));
  assert.deepEqual(keys(min), ["h:h1", "p:10.0.0.5", "p:203.0.113.9", "s:1", "s:2"]);
  // a service: 3389/tcp exactly; 443 any protocol; udp any 53/udp connection
  assert.deepEqual(keys(applyGraphFilter(DATA, F({ service: "3389/tcp" }))), ["h:h1", "p:203.0.113.9", "s:2"]);
  assert.deepEqual(keys(applyGraphFilter(DATA, F({ service: "443" }))), ["h:h1", "p:10.0.0.5", "p:203.0.113.9", "s:1", "s:2"]);
  assert.deepEqual(keys(applyGraphFilter(DATA, F({ service: "udp" }))), ["h:h1", "h:h2", "p:198.51.100.7", "s:1", "s:3"]);
  // filters add up: OUTLIER off and 443: only s1
  assert.deepEqual(keys(applyGraphFilter(DATA, F({ outlier: false, service: "443" }))), ["h:h1", "p:10.0.0.5", "s:1"]);
});

test("graph filter: the typed fields are read leniently, and the filter is put in words", () => {
  assert.equal(minFlowsOf(""), 1); assert.equal(minFlowsOf("0"), 1); assert.equal(minFlowsOf("-4"), 1); assert.equal(minFlowsOf("abc"), 1);
  assert.equal(minFlowsOf("7"), 7); assert.equal(minFlowsOf("7.9"), 7);
  assert.equal(serviceTest(""), null); assert.equal(serviceTest("   "), null);
  const t = (q, sv) => serviceTest(q)(sv);
  assert.ok(t("3389/TCP", "3389/tcp") && !t("3389/tcp", "3389/udp") && !t("3389/tcp", "13389/tcp"));
  assert.ok(t("443", "443/tcp") && t("443", "443/udp") && !t("443", "8443/tcp"));
  assert.ok(t("tcp", "22/tcp") && t("/udp", "53/udp") && !t("udp", "53/tcp"));
  assert.ok(t("icmp", "0/icmp") && t("44", "8443/tcp") === false);
  assert.ok(t("3389/t", "3389/tcp") && !t("3389/t", "3389/udp") && t("443/", "443/udp") && !t("33/tcp", "3389/tcp"), "a service as it is typed");
  assert.ok(t("/tc", "3389/tcp") && !t("/tc", "53/udp"), "other text: a service containing it");
  assert.equal(hasConnectionFilter(F({ minFlows: "1" })), false);
  assert.equal(hasConnectionFilter(F({ service: " " })), false);
  assert.equal(hasConnectionFilter(F({ minFlows: "2" })), true);
  assert.equal(isFiltering(F({ outlier: false })), true);
  assert.equal(filterSummary(F({ normal: false, internal: false, listedOnly: true, minFlows: "5", service: "3389/tcp" })),
    "sessions: OUTLIER, CLUSTER · peers: external · listed by threat intel only · at least 5 flows · service 3389/tcp");
  assert.equal(filterSummary(F({ normal: false, outlier: false, cluster: false, internal: false, external: false })), "sessions: none · peers: none");
});

test("saved image: the pixel ratio gives the width asked, within the GPU's largest drawing; never below the screen's", () => {
  assert.deepEqual(exportSize(1500, 640, 3840, 16384), { ratio: 2.56, width: 3840, height: 1638, clamped: false });
  // 8K of a 1500 x 640 box at a GPU limit of 8192: cut to 8192 wide
  const k8 = exportSize(1500, 640, 7680, 8192);
  assert.equal(k8.width, 7680); assert.equal(k8.clamped, false);
  const cut = exportSize(1500, 640, 7680, 4096);
  assert.equal(cut.width, 4096); assert.equal(cut.clamped, true);
  // a tall box: the height is the side that binds
  const tall = exportSize(800, 3000, 3840, 8192);
  assert.equal(tall.height, 8192); assert.ok(tall.clamped);
  // a box wider than the width asked: drawn at the screen's size, not shrunk
  assert.equal(exportSize(2400, 640, 1920, 8192).ratio, 1);
  assert.deepEqual(EXPORT_WIDTHS.map(([w]) => w), [1920, 3840, 7680]);
  assert.equal(EXPORT_DEFAULT_WIDTH, 3840);
  // the GPU's limit: the least of viewport, renderbuffer and texture sizes; 4096 when unknown
  const gl = (vp, rb, tx) => ({ MAX_VIEWPORT_DIMS: 1, MAX_RENDERBUFFER_SIZE: 2, MAX_TEXTURE_SIZE: 3, getParameter: (p) => [null, vp, rb, tx][p] });
  assert.equal(gpuMaxSide(gl([16384, 16384], 16384, 8192)), 8192);
  assert.equal(gpuMaxSide(gl([32767, 32767], 16384, 16384)), 16384);
  assert.equal(gpuMaxSide(null), 4096);
});

test("saved image: the file name says the scope and the UTC minute, in letters, digits, dots and hyphens", () => {
  const at = new Date(Date.UTC(2026, 11, 28, 10, 41, 30));
  assert.equal(exportFileName("Anomalous source IPs", at), "fortiprint-graph-anomalous-source-ips-20261228-1041Z.png");
  assert.equal(exportFileName("10.10.1.23", at), "fortiprint-graph-10.10.1.23-20261228-1041Z.png");
  assert.equal(exportFileName("2001:db8::1", at), "fortiprint-graph-2001-db8-1-20261228-1041Z.png");
  assert.equal(exportFileName("", at), "fortiprint-graph-graph-20261228-1041Z.png");
  assert.match(exportFileName("x".repeat(200), at), /^fortiprint-graph-x{48}-20261228-1041Z\.png$/);
});

test("saved image: the footer's key wraps into rows within the width, and the caption breaks between words", () => {
  const measure = (text, px) => text.length * px * 0.5;
  const items = Array.from({ length: 8 }, (_, i) => ({ shape: "circle", color: "#000", text: `Item number ${i}` }));
  const wide = footerLayout(items, "short caption", 2000, measure);
  assert.equal(wide.rows.length, 1);
  const narrow = footerLayout(items, "short caption", 400, measure);
  assert.ok(narrow.rows.length > 1);
  for (const row of narrow.rows) {
    const last = row[row.length - 1];
    assert.ok(last.x + 12 + 6 + measure(last.item.text, 12) <= 400 - 10 || row.length === 1, "each row within the width");
  }
  assert.ok(narrow.height > wide.height);
  const cap = footerLayout([], "FortiPrint network graph · Anomalous source IPs · 6 source IPs · 14 sessions · 146 peers · filter: none\nsecond line", 300, measure);
  assert.ok(cap.lines.length >= 3);
  for (const line of cap.lines) assert.ok(measure(line, 11) <= 300 - 20 || !line.includes(" "), line);
  assert.equal(cap.lines[cap.lines.length - 1], "second line");
  assert.ok(cap.lines.join(" ").includes("6 source IPs"));
});

test("saved image: the caption says the scope, the counts shown, the filter, the pinned node, and the run's and the saving's times in UTC", () => {
  const runAt = Date.UTC(2026, 11, 10, 17, 8, 41), saved = new Date(Date.UTC(2026, 11, 28, 12, 5, 9));
  assert.equal(graphCaption({ scope: "Anomalous source IPs", counts: { host: 6, session: 14, peer: 146 }, runAt, saved }),
    "FortiPrint network graph · Anomalous source IPs · 6 source IPs · 14 sessions · 146 peers · filter: none\n"
    + "Detection run of 2026-12-10 17:08 UTC · saved 2026-12-28 12:05 UTC");
  assert.equal(graphCaption({ scope: "Source IP 10.10.1.23", counts: { host: 1, session: 1, peer: 1234 }, filter: "listed by threat intel only",
    pinned: "10.10.1.23", runAt, saved }).split("\n")[0],
    "FortiPrint network graph · Source IP 10.10.1.23 · 1 source IP · 1 session · 1,234 peers · filter: listed by threat intel only · pinned: 10.10.1.23");
  assert.match(graphCaption({ scope: "x", counts: { host: 0, session: 0, peer: 0 }, runAt: undefined, saved }), /Detection run of unknown time/);
});
