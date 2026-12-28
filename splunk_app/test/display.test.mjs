// 0.4.1's display fixes, checked in node: the similarity histograms' chart option as ECharts itself lays it out (its
// server-side renderer, the bars' drawn heights in px), the Sessions over time chart's threshold lines and their key, the
// Network graph's label placement, and the line over a table wider than its box; 0.5.0's Source IPs per pattern chart. What a browser draws is measured by
// tools/ui_layout_check.cjs (npm run check:layout) in Chromium; the page's rendered parts by forms.test.mjs.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import * as echarts from "echarts";
import { newPage, loadUi } from "./_dom.mjs";
import { placeLabels, placeLabelsWithStats, LABEL_SIDES, PLACE_BUDGET, segmentHits } from "../src/ui/graphlabels.js";
import { timelineThresholdKeys } from "../src/ui/triage.js";
import { fmtNum } from "../src/ui/format.js";
import { PATTERNS } from "../src/engine/analyst.js";

const VARS = { "--surface-1": "#ffffff", "--text-primary": "#1d1d1f", "--text-secondary": "#5b5b66", "--series-1": "#2a78d6" };
let ui, patUi;
before(async () => {
  newPage();
  // the theme's colours (charts.jsx's themeVars reads them from the page's computed style)
  globalThis.getComputedStyle = () => ({ getPropertyValue: (n) => VARS[n] ?? "#808080" });
  ui = await loadUi({ "./charts.jsx": ["histogramOption", "timelineOption", "LOG_AXIS_MIN", "threatActivityOption", "sourceActivityOption", "MIN_BAR_PX"], "./components.jsx": ["columnsOutOfView", "scrollHintText"] });
  patUi = await loadUi({ "./views/patterns.jsx": ["patternChartOption"] }, { views: ["patterns"] });
  // ECharts measures text with a canvas, which node has not: 7 px a character
  echarts.setPlatformAPI({ measureText: (text) => ({ width: String(text).length * 7 }) });
}, { timeout: 120_000 });

/** The option laid out by ECharts (600 x 240 px): each bar's drawn height in px (0 for none), the value axis's labels. */
function layOut(option) {
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width: 600, height: 240 });
  try {
    c.setOption(option);
    const data = c.getModel().getSeriesByIndex(0).getData();
    const bars = Array.from({ length: data.count() }, (_, i) => Math.abs(data.getItemLayout(i)?.height || 0));
    const labels = c.getModel().getComponent("yAxis", 0).axis.getViewLabels().map((l) => ({ value: Number(l.tick?.value ?? l.tickValue), text: l.formattedLabel }));
    const texts = c.getZr().storage.getDisplayList(true).filter((el) => el.style?.text).map((el) => el.style.text);
    return { bars, labels, texts };
  } finally { c.dispose(); }
}

test("similarity histogram on its log scale: every bin that holds sessions draws a bar (one session too), an empty bin draws nothing, the ticks name real counts", async () => {
  // as on the demo: one session in a bin, next to 825 in another
  const counts = [0, 1, 0, 825, 3, 0, 1, 2, 0, 10, 0, 0, 4];
  const hist = { lo: 0.5, hi: 1, counts };
  const option = ui.histogramOption({ hist, thresholds: { outlier: 0.9313 }, logY: true });
  const { bars, labels } = layOut(option);
  counts.forEach((n, i) => {
    if (n > 0) assert.ok(bars[i] >= 10, `bin ${i} (${n} session(s)) drawn ${bars[i]} px`);
    else assert.equal(bars[i], 0, `empty bin ${i} drawn ${bars[i]} px`);
  });
  // the scale stays a log scale and in order: more sessions, a taller bar; one session is the shortest bar there is
  const byCount = [1, 2, 3, 4, 10, 825].map((n) => bars[counts.indexOf(n)]);
  for (let i = 1; i < byCount.length; i++) assert.ok(byCount[i] > byCount[i - 1], `taller with more sessions: ${byCount}`);
  // log scale: 825 sessions about 11 times as tall as 1 (log(825 / 0.5) / log(1 / 0.5)), not 825 times
  assert.ok(byCount[5] / byCount[0] > 9 && byCount[5] / byCount[0] < 13, `log scale: 825 sessions ${byCount[5]} px against 1 session ${byCount[0]} px`);
  // the axis starts half a session down; that tick has no label, and every label is a whole count (1, 10, 100, 1,000)
  assert.equal(option.yAxis.type, "log");
  assert.equal(option.yAxis.min, ui.LOG_AXIS_MIN);
  assert.ok(labels.some((l) => l.value < 1), JSON.stringify(labels));
  for (const l of labels) assert.equal(l.text, l.value < 1 ? "" : fmtNum(l.value), JSON.stringify(l));
  assert.deepEqual(labels.filter((l) => l.text).map((l) => l.value), [1, 10, 100, 1000]);
});

test("similarity histogram: the tooltip gives the bin's real count, one session in the singular, and its similarity range", () => {
  const hist = { lo: 0, hi: 1, counts: [0, 1, 825, 2] };
  for (const logY of [true, false]) {
    const option = ui.histogramOption({ hist, thresholds: { outlier: 0.9 }, logY });
    const tip = (i) => option.tooltip.formatter({ value: option.series[0].data[i] });
    assert.ok(tip(1).startsWith("<b>1 session</b><br/>") && tip(1).includes("similarity 0.250–0.500"), tip(1));
    assert.ok(tip(2).startsWith("<b>825 sessions</b><br/>") && tip(2).includes("similarity 0.500–0.750"), tip(2));
    assert.ok(tip(3).startsWith("<b>2 sessions</b><br/>"), tip(3));
    // the bar's value is the count (log or not): the bar's height and the tooltip say the same
    assert.deepEqual(option.series[0].data.map((d) => d[1]), logY ? [null, 1, 825, 2] : [0, 1, 825, 2]);
  }
});

test("similarity histogram on a linear scale (logY off) is as before: bars from 0, whole-number ticks", () => {
  const counts = [0, 1, 0, 6, 3];
  const option = ui.histogramOption({ hist: { lo: 0, hi: 1, counts }, logY: false });
  assert.equal(option.yAxis.type, "value");
  assert.equal(option.yAxis.minInterval, 1);
  assert.equal(option.yAxis.min, undefined);
  const { bars } = layOut(option);
  counts.forEach((n, i) => assert.ok(n > 0 ? bars[i] > 0 : bars[i] === 0, `bin ${i}: ${n} -> ${bars[i]} px`));
});

test("Sessions over time: the threshold lines are drawn with no label in the chart; the key under it names them", () => {
  const results = [{ start: 1796860800, nn_score: 0.93, types: [], session_id: "a@1", entity: "a" }, { start: 1796864400, nn_score: 0.5, types: ["OUTLIER"], session_id: "b@1", entity: "b" }];
  for (const thresholds of [{ outlier: 0.9313, cluster: 0.97 }, { outlier: 0.9313, cluster: 0.97, cap_outlier: 0.88 }]) {
    const option = ui.timelineOption({ results, thresholds });
    const ml = option.series[0].markLine;
    assert.equal(ml.label.show, false);
    const keys = timelineThresholdKeys(thresholds);
    assert.deepEqual(ml.data.map((d) => [d.name, d.yAxis, d.lineStyle?.type ?? "solid"]), keys.map((k) => [k.name, k.value, k.dashed ? "dashed" : "solid"]));
    // laid out by ECharts: no text in the chart names a threshold
    const { texts } = layOut(option);
    assert.deepEqual(texts.filter((t) => /threshold/i.test(t)), []);
    assert.ok(texts.includes("Normal") && texts.includes("OUTLIER"), "the legend is drawn");
  }
  assert.deepEqual(timelineThresholdKeys({ outlier: 0.9313, cluster: 0.97 }), [{ name: "OUTLIER threshold 0.9313", value: 0.9313, dashed: false }]);
  assert.deepEqual(timelineThresholdKeys({ outlier: 0.9, cap_outlier: 0.85 }).map((k) => [k.name, k.dashed]),
    [["OUTLIER threshold 0.9", false], ["cap-boundary threshold 0.85", true]]);
  assert.deepEqual(timelineThresholdKeys({ outlier: 0.9, cap_outlier: null }).length, 1);
  assert.deepEqual(timelineThresholdKeys(null), []);
  assert.equal(ui.timelineOption({ results, thresholds: null }).series[0].markLine, undefined);
});

// ---- the Network graph's labels ----

// a label's boxes as sigma.js measures them (nodeLabelBox): `w` px of text, 12 px high, 3 px from a node of radius r
const boxes = (w, r = 5) => ({
  right: { minX: r + 3, maxX: r + 3 + w, minY: -6, maxY: 6 }, left: { minX: -(r + 3 + w), maxX: -(r + 3), minY: -6, maxY: 6 },
  above: { minX: -w / 2, maxX: w / 2, minY: -(r + 15), maxY: -(r + 3) }, below: { minX: -w / 2, maxX: w / 2, minY: r + 3, maxY: r + 15 },
});
const lab = (key, x, y, w = 100) => ({ key, x, y, boxes: boxes(w) });
const node = (key, x, y, r = 5) => ({ key, x, y, r });
const at = (l, side) => { const b = l.boxes[side]; return { minX: l.x + b.minX, maxX: l.x + b.maxX, minY: l.y + b.minY, maxY: l.y + b.maxY }; };
const overlap = (a, b) => Math.max(0, Math.min(a.maxX, b.maxX) - Math.max(a.minX, b.minX)) * Math.max(0, Math.min(a.maxY, b.maxY) - Math.max(a.minY, b.minY));
const place = (labels, nodes = labels.map((l) => node(l.key, l.x, l.y)), edges = [], width = 800, height = 600) => placeLabels({ labels, nodes, edges, width, height });

test("graph labels: each label stays right of its node where that is free", () => {
  const ls = [lab("a", 100, 100), lab("b", 100, 300), lab("c", 400, 200)];
  assert.deepEqual([...place(ls)], [["a", "right"], ["b", "right"], ["c", "right"]]);
  assert.deepEqual(LABEL_SIDES, ["right", "left", "below", "above"]);
});

test("graph labels: a label moves off another label (the more important one, first, keeps its side), and none overlaps another", () => {
  // b's node is 10 px under a's: both labels on the right would overlap
  const ls = [lab("a", 300, 100), lab("b", 300, 110), lab("c", 300, 120)];
  const sides = place(ls);
  assert.equal(sides.get("a"), "right");
  assert.notEqual(sides.get("b"), "right");
  const placed = ls.map((l) => at(l, sides.get(l.key)));
  for (let i = 0; i < placed.length; i++) for (let j = i + 1; j < placed.length; j++) assert.equal(overlap(placed[i], placed[j]), 0, `${ls[i].key}/${ls[j].key}: ${[...sides]}`);
});

test("graph labels: a label moves off a node (its background would hide it), and off the box's edge (its text would be cut)", () => {
  const ls = [lab("a", 200, 200)];
  // a peer 40 px right of a: on a's right label
  assert.equal(place(ls, [node("a", 200, 200), node("p", 240, 200, 3)]).get("a"), "left");
  // peers right and left: below
  assert.equal(place(ls, [node("a", 200, 200), node("p", 240, 200, 3), node("q", 160, 200, 3)]).get("a"), "below");
  // a node 20 px from the box's right edge: its label on the right would run past it
  assert.equal(place([lab("e", 780, 300)]).get("e"), "left");
  // every side holds nodes: the side with the fewest
  const crowd = [node("a", 200, 200), node("r1", 240, 200, 3), node("r2", 280, 200, 3), node("l1", 160, 200, 3), node("l2", 120, 200, 3), node("u1", 200, 186, 3),
    node("d1", 200, 214, 3), node("d2", 230, 214, 3)];
  assert.equal(place(ls, crowd).get("a"), "above");
});

test("graph labels: edges count for less than a node: a label moves to cross two fewer edges, not one", () => {
  const ls = [lab("a", 200, 200)];
  const nodes = [node("a", 200, 200)];
  const vertical = (x) => ({ x1: x, y1: 0, x2: x, y2: 600 });
  // one edge across the right side: still right (left is 12 cost units, an edge 10)
  assert.equal(place(ls, nodes, [vertical(250)]).get("a"), "right");
  // three edges across the right side: left
  assert.equal(place(ls, nodes, [vertical(230), vertical(250), vertical(270)]).get("a"), "left");
  assert.equal(segmentHits({ minX: 0, maxX: 10, minY: 0, maxY: 10 }, -5, 5, 15, 5), true);
  assert.equal(segmentHits({ minX: 0, maxX: 10, minY: 0, maxY: 10 }, -5, 20, 15, 20), false);
  assert.equal(segmentHits({ minX: 0, maxX: 10, minY: 0, maxY: 10 }, -5, -5, -1, 15), false);
});

test("graph labels: the more important label takes its side first, in whatever order the labels come (OUTLIER and CLUSTER sessions, z 4, before source IPs, z 3)", () => {
  // a source IP's node 10 px over an OUTLIER session's: both labels want the right side
  const ip = { ...lab("10.10.1.23", 300, 100), z: 3 }, outlier = { ...lab("OUTLIER 20261210T084100Z", 300, 110), z: 4 };
  for (const order of [[ip, outlier], [outlier, ip]]) {
    const sides = place(order);
    assert.equal(sides.get(outlier.key), "right", order.map((l) => l.key).join(" then "));
    assert.equal(sides.get(ip.key), "left");
  }
  // between equals, the order given
  const a = { ...lab("a", 300, 100), z: 3 }, b = { ...lab("b", 300, 110), z: 3 };
  assert.equal(place([a, b]).get("a"), "right");
  assert.equal(place([b, a]).get("b"), "right");
});

// the rule as graphlabels.js states it, for each label against every node, edge and label placed before it: no grid, no
// budget (what the grid must give)
function placeEveryPair({ labels, nodes, edges, width, height }) {
  const PREFER = { right: 0, left: 12, below: 16, above: 16 }, GAP = 2, view = { minX: 0, minY: 0, maxX: width, maxY: height };
  const discIn = (b, n) => { const dx = n.x - Math.max(b.minX, Math.min(n.x, b.maxX)), dy = n.y - Math.max(b.minY, Math.min(n.y, b.maxY)); return dx * dx + dy * dy < n.r * n.r; };
  const todo = labels.map((l) => ({ l, cands: LABEL_SIDES.filter((side) => l.boxes[side]).map((side) => ({ side, b: at(l, side) })) }))
    .filter(({ cands }) => cands.some(({ b }) => overlap(b, view) > 0))
    .sort((x, y) => (y.l.z ?? 0) - (x.l.z ?? 0));
  const sides = new Map(), placed = [];
  for (const { l, cands } of todo) {
    let best = null;
    for (const { side, b } of cands) {
      const g = { minX: b.minX - GAP, maxX: b.maxX + GAP, minY: b.minY - GAP, maxY: b.maxY + GAP };
      let cost = PREFER[side];
      for (const p of placed) if (overlap(g, p) > 0) cost += 1e6 * (1 + overlap(g, p));
      for (const n of nodes) if (n.key !== l.key && discIn(b, n)) cost += 1e4;
      cost += 100 * ((b.maxX - b.minX) * (b.maxY - b.minY) - overlap(b, view));
      for (const e of edges) if (segmentHits(b, e.x1, e.y1, e.x2, e.y2)) cost += 10;
      if (!best || cost < best.cost) best = { side, cost, b };
    }
    placed.push(best.b);
    sides.set(l.key, best.side);
  }
  return sides;
}
// a graph of `nodes` nodes spread over a box (some past its edges), `labels` of them labelled (z 3 or 4), `edges` edges
function randomGraph(seed, { nodes: nn, labels: nl, edges: ne, width = 800, height = 600 }) {
  let t = seed >>> 0;
  const rnd = () => { t = (t + 0x6d2b79f5) >>> 0; let x = Math.imul(t ^ (t >>> 15), 1 | t); x ^= x + Math.imul(x ^ (x >>> 7), 61 | x); return ((x ^ (x >>> 14)) >>> 0) / 4294967296; };
  const nodes = Array.from({ length: nn }, (_, i) => node(`n${i}`, -60 + rnd() * (width + 120), -60 + rnd() * (height + 120), 2 + rnd() * 6));
  const labels = nodes.slice(0, nl).map((n) => ({ key: n.key, x: n.x, y: n.y, z: rnd() < 0.3 ? 4 : 3, boxes: boxes(30 + rnd() * 150, n.r) }));
  const edges = Array.from({ length: ne }, () => { const a = nodes[Math.floor(rnd() * nn)], b = nodes[Math.floor(rnd() * nn)]; return { x1: a.x, y1: a.y, x2: b.x, y2: b.y }; });
  return { labels, nodes, edges, width, height };
}

test("graph labels: the grid gives the sides the rule gives with every node, edge and label looked at, on 40 random graphs; a label out of sight is left as it is", () => {
  let moved = 0, total = 0, outOfSight = 0;
  for (let seed = 1; seed <= 40; seed++) {
    const g = randomGraph(seed, { nodes: 40 + seed * 8, labels: 10 + seed, edges: 60 + seed * 12 });
    const want = placeEveryPair(g), got = placeLabels(g);
    assert.deepEqual([...got].sort(), [...want].sort(), `seed ${seed}`);
    total += want.size;
    moved += [...want.values()].filter((side) => side !== "right").length;
    outOfSight += g.labels.length - want.size;
  }
  // the cases test something: many labels moved, some out of sight
  assert.ok(moved > total / 5 && outOfSight > 0, `${moved} of ${total} moved, ${outOfSight} out of sight`);
  // out of sight: every side outside the box; one side in it is enough to be placed
  const far = lab("far", 1000, 300), edge = lab("edge", 805, 300, 100);
  const sides = place([far, edge], [node("far", 1000, 300), node("edge", 805, 300)]);
  assert.equal(sides.has("far"), false);
  assert.equal(sides.get("edge"), "left");
});

test("graph labels: the grid keeps the work small: 300 labels among 3,000 nodes and 5,000 edges are all placed within the budget, with a tenth of the tests of every side against every item", () => {
  const g = randomGraph(7, { nodes: 3000, labels: 300, edges: 5000, width: 1600, height: 1000 });
  const { sides, stats } = placeLabelsWithStats(g);
  assert.equal(stats.past_budget, 0);
  assert.equal(stats.placed, stats.in_view);
  assert.equal(sides.size, stats.in_view);
  assert.ok(stats.in_view > 250, `${stats.in_view} in sight`);
  // every label's four sides against every node and edge: about 300 x 4 x 8,000 = 9.6 million tests
  const everyPair = stats.in_view * LABEL_SIDES.length * (g.nodes.length + g.edges.length);
  assert.ok(stats.work < everyPair / 10 && stats.work < PLACE_BUDGET, `${stats.work} units of work (every pair: ${everyPair})`);
});

test("graph labels: past the work budget the labels not yet placed, the least important, stay right; the most important are placed first", () => {
  // 1,000 labels on one spot (each looks at all those placed before it), the 4 OUTLIER labels given last
  const n = 1000;
  const labels = Array.from({ length: n }, (_, i) => ({ ...lab(`l${i}`, 400, 300, 60), z: i >= n - 4 ? 4 : 3 }));
  const { sides, stats } = placeLabelsWithStats({ labels, nodes: [], edges: [], width: 800, height: 600 });
  assert.ok(stats.past_budget > 100 && stats.placed > 4, JSON.stringify(stats));
  assert.equal(stats.placed + stats.past_budget, n);
  assert.equal(sides.size, n);
  // the 4 OUTLIER labels, first: a side each
  assert.deepEqual(labels.slice(n - 4).map((l) => sides.get(l.key)), ["right", "left", "below", "above"]);
  // the last labels given (the least important, past the budget): right
  for (const l of labels.slice(n - 4 - stats.past_budget, n - 4)) assert.equal(sides.get(l.key), "right", l.key);
  // and the work stops near the budget (one label's work past it at most)
  assert.ok(stats.work < PLACE_BUDGET * 1.05, `${stats.work}`);
  // so many items in sight that finding their cells passes the budget: every label in sight stays right, and the cells
  // are not looked for past the budget (80,000 edges across the box lie on about 2.5 million cells)
  const many = Array.from({ length: 80000 }, (_, i) => ({ x1: 0, y1: (i % 100) * 6, x2: 800, y2: 600 - (i % 100) * 6 }));
  const few = [lab("a", 30, 20), lab("b", 30, 30), lab("c", 1100, 100), lab("d", 600, 580)];
  const r = placeLabelsWithStats({ labels: few, nodes: [], edges: many, width: 800, height: 600 });
  assert.deepEqual([...r.sides], [["a", "right"], ["b", "right"], ["d", "right"]]);
  assert.deepEqual([r.stats.placed, r.stats.past_budget], [0, 3]);
  assert.ok(r.stats.work < PLACE_BUDGET * 1.05, `${r.stats.work}`);
});

// ---- the line over a table wider than its box ----

test("a table wider than its box: the line over it names the columns out of view and which way to scroll", () => {
  // the 0.4.0 Anomalies table at 1600 px with a session open: its columns (1,045 px as measured, rounded) in a 774 px box
  const widths = [["Assessment", 179], ["Score", 96], ["Execution", 102], ["Evidence", 72], ["Type", 97], ["Source IP", 88], ["Start (UTC)", 150], ["NN sim.", 63], ["Top signal", 114], ["Disposition", 84]];
  const heads = (scroll) => { let x = 10 - scroll; return widths.map(([label, w]) => { const h = { label, left: x, right: x + w }; x += w; return h; }); };
  const box = { left: 10, right: 784 };
  const right = ui.columnsOutOfView(box, heads(0));
  assert.deepEqual(right.map((h) => [h.label, h.side]), [["Start (UTC)", "right"], ["NN sim.", "right"], ["Top signal", "right"], ["Disposition", "right"]]);
  assert.equal(ui.scrollHintText(right), "→ Scroll sideways for 4 more columns: Start (UTC), NN sim., Top signal, Disposition");
  // scrolled to the end: the first two are out of view on the left
  const left = ui.columnsOutOfView(box, heads(1045 - 774));
  assert.equal(ui.scrollHintText(left), "← Scroll sideways for 2 more columns: Assessment, Score");
  // half way: both sides
  assert.ok(ui.scrollHintText(ui.columnsOutOfView(box, heads(120))).startsWith("↔ Scroll sideways for "));
  assert.equal(ui.scrollHintText([{ label: "Disposition", side: "right" }]), "→ Scroll sideways for 1 more column: Disposition");
  // a column within a pixel of the edge is in view; a table that fits says nothing
  assert.deepEqual(ui.columnsOutOfView({ left: 10, right: 100 }, [{ label: "x", left: 9.5, right: 100.8 }]), []);
  assert.equal(ui.scrollHintText([]), "");
});

test("Source IPs per pattern (0.5.0): a bar per pattern in the library's order, stacked by level and a hatched \"not flagged\" segment; each bar's drawn length follows its source IPs", () => {
  const T = { surface: "#ffffff", text: "#1d1d1f", text2: "#5b5b66", grid: "#e5e5ea", axis: "#c7c7cc", base: "#8e8e93",
              critical: "#c0392b", serious: "#d35400", warning: "#b7950b" };
  const lv = (likely, suspected, possible, nf) => ({ likely, suspected, possible, unknown: 0, no_indication: 0, not_flagged: nf });
  const rows = [
    { key: "horizontal_scanning", sources: 3, sources_by_level: lv(3, 0, 0, 0) },
    { key: "management_service_access", sources: 58, sources_by_level: lv(3, 0, 0, 55) },
    { key: "vertical_scanning", sources: 0, sources_by_level: lv(0, 0, 0, 0) },
    { key: "command_and_control", sources: 12, sources_by_level: lv(1, 4, 2, 5) },
  ];
  const option = patUi.patternChartOption({ rows, t: T });
  assert.deepEqual(option.yAxis.data, rows.map((r) => PATTERNS[r.key][0]));
  assert.equal(option.yAxis.data[1], "new management-service access");
  assert.deepEqual(option.series.map((x) => x.name), ["likely", "suspected", "possible", "unknown", "no indication", "not flagged"]);
  assert.ok(option.series.every((x) => x.stack === "sources" && x.type === "bar"));
  const nf = option.series.at(-1);
  assert.ok(nf.itemStyle.decal, "the not-flagged segment is hatched (not colour alone)");
  assert.equal(nf.itemStyle.borderType, "dashed");
  assert.deepEqual(option.series.slice(0, 3).map((x) => x.itemStyle.color), [T.critical, T.serious, T.warning]);
  // each bar's segments add up to its source IPs
  rows.forEach((r, i) => assert.equal(option.series.reduce((n, x) => n + (x.data[i] ?? 0), 0), r.sources, r.key));
  // laid out by ECharts: the stacked length of each bar is in proportion to its source IPs; a pattern at 0 draws nothing
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width: 600, height: 240 });
  try {
    c.setOption(option);
    const len = rows.map((_, i) => option.series.reduce((n, _x, k) => n + Math.abs(c.getModel().getSeriesByIndex(k).getData().getItemLayout(i)?.width || 0), 0));
    assert.equal(len[2], 0);
    assert.ok(Math.abs(len[1] / len[0] - 58 / 3) < 0.5, `58 against 3 source IPs: ${len[1]} px against ${len[0]} px`);
    assert.ok(Math.abs(len[3] / len[0] - 12 / 3) < 0.2, `12 against 3: ${len[3]} px against ${len[0]} px`);
    const texts = c.getZr().storage.getDisplayList(true).filter((el) => el.style?.text).map((el) => el.style.text);
    assert.ok(texts.includes("not flagged") && texts.includes("likely"), "the legend names the segments");
    assert.ok(texts.includes("source IPs"));
  } finally { c.dispose(); }
});

test("Source IPs per pattern: a segment at 0 is no data, so nothing is drawn for it (at 0 the not-flagged segment's dashed border drew a tick at the bar's end, and a bar at 0 one at the axis); the tooltip still reads 0 for it", () => {
  const T = { surface: "#ffffff", text: "#1d1d1f", text2: "#5b5b66", grid: "#e5e5ea", axis: "#c7c7cc", base: "#8e8e93",
              critical: "#c0392b", serious: "#d35400", warning: "#b7950b" };
  const KEYS = ["likely", "suspected", "possible", "unknown", "no_indication", "not_flagged"];
  const lv = (likely, suspected, possible, nf) => ({ likely, suspected, possible, unknown: 0, no_indication: 0, not_flagged: nf });
  const rows = [
    { key: "horizontal_scanning", sources: 3, sources_by_level: lv(3, 0, 0, 0) },
    { key: "management_service_access", sources: 58, sources_by_level: lv(3, 0, 0, 55) },
    { key: "vertical_scanning", sources: 0, sources_by_level: lv(0, 0, 0, 0) },
    { key: "exfiltration", sources: 2, sources_by_level: lv(0, 0, 0, 2) },
  ];
  const option = patUi.patternChartOption({ rows, t: T });
  assert.deepEqual(option.series.map((x) => x.data.map((v) => v ?? 0)), KEYS.map((k) => rows.map((r) => r.sources_by_level[k])), "the numbers, a 0 as no data");
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width: 600, height: 240 });
  try {
    c.setOption(option);
    let drawn = 0;
    option.series.forEach((x, k) => {
      const data = c.getModel().getSeriesByIndex(k).getData();
      rows.forEach((r, i) => {
        const v = r.sources_by_level[KEYS[k]], el = data.getItemGraphicEl(i);
        if (v) { assert.ok(el && Math.abs(el.shape.width) > 0, `${x.name} of ${r.key} (${v}) is drawn`); drawn++; }
        else assert.ok(!el, `${x.name} of ${r.key} at 0: nothing drawn (${el ? `a ${el.shape?.width} px rect, stroke ${el.style?.stroke}` : ""})`);
      });
    });
    assert.equal(drawn, 4, "one element per non-zero segment");
    // and in what the renderer draws: no rect with the not-flagged segment's dashed border outside its 2 non-zero bars
    const dashed = c.getZr().storage.getDisplayList(true).filter((el) => el.type === "rect" && el.style?.lineDash && el.style?.stroke === T.text2);
    assert.equal(dashed.length, 2, `dashed rects: ${dashed.length}`);
  } finally { c.dispose(); }
  // the tooltip reads a segment at 0 as 0, not as ECharts' "-" for no data
  assert.equal(option.tooltip.valueFormatter(null), "0");
  assert.equal(option.tooltip.valueFormatter(undefined), "0");
  assert.equal(option.tooltip.valueFormatter(55), "55");
  assert.equal(option.tooltip.valueFormatter(1234), "1,234");
});

// ---- Threat IPs (0.5.0): the activity charts ----

const H = 3600, TD = Date.UTC(2026, 11, 1) / 1000;
/** Laid out by ECharts (600 x 240 px): fn gets the chart and the texts drawn. */
function drawn(option, fn) {
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width: 600, height: 240 });
  try {
    c.setOption(option);
    const list = c.getZr().storage.getDisplayList(true);
    return fn({ c, texts: list.filter((el) => el.style?.text).map((el) => el.style.text) });
  } finally { c.dispose(); }
}

test("Threat IPs Source IPs over time: active source IPs (bars) and likely or suspected source IPs (a line on its own right axis); the compared halves shaded and named, each over its whole UTC day", () => {
  const buckets = Array.from({ length: 48 }, (_, i) => ({ t: TD + i * H, sources: 3 + (i % 5), likely_suspected: i % 7 === 0 ? 1 : 0, flows: 40 + i, blocked: i % 3 }));
  const change = { shown: true, days: 2, a: [TD, TD + 86400], b: [TD + 86400, TD + 2 * 86400] };
  const option = ui.threatActivityOption({ series: { unit: H, buckets }, change, kind: "sources" });
  assert.deepEqual(option.series.map((x) => [x.name, x.type, x.yAxisIndex ?? 0]), [["Active source IPs", "bar", 0], ["Likely or suspected source IPs", "line", 1]]);
  assert.equal(option.yAxis.length, 2);
  assert.equal(option.yAxis[1].position, "right");
  // a bar in the middle of its hour
  assert.deepEqual(option.series[0].data[0], [(TD + H / 2) * 1000, 3]);
  const area = option.series[0].markArea;
  assert.deepEqual(area.data.map(([from, to]) => [from.name, from.xAxis, to.xAxis]),
    [["first half", TD * 1000, (TD + 86400) * 1000], ["second half", (TD + 86400) * 1000, (TD + 2 * 86400) * 1000]]);
  // the tooltip names the hour in UTC
  const tip = option.tooltip.formatter([{ value: [(TD + 9 * H + H / 2) * 1000, 4], marker: "", seriesName: "Active source IPs" }]);
  assert.ok(tip.startsWith("12-01 09:00 UTC"), tip);
  drawn(option, ({ texts, c }) => {
    for (const t of ["first half", "second half", "Active source IPs", "Likely or suspected source IPs", "source IPs", "likely or suspected"]) assert.ok(texts.includes(t), t);
    // the shaded halves are drawn: the first from the axis's start to the middle of the time axis, the second after it
    const x = c.getModel().getComponent("xAxis", 0).axis;
    const [a0, a1, b1] = [TD, TD + 86400, TD + 2 * 86400].map((v) => x.dataToCoord(v * 1000));
    assert.ok(a0 < a1 && a1 < b1 && b1 - a1 > 100, `halves at ${a0}, ${a1}, ${b1} px`);
  });
  // no change shown: nothing shaded, no half named
  const none = ui.threatActivityOption({ series: { unit: H, buckets }, change: { shown: false, reason: "short", whole_days: 1, slack_s: 1800 }, kind: "sources" });
  assert.equal(none.series[0].markArea, undefined);
  drawn(none, ({ texts }) => assert.ok(!texts.includes("first half") && !texts.includes("second half")));
});

test("Threat IPs Flows over time: analysed and blocked flows (bars, one axis); per UTC day over more than two days", () => {
  const D = 86400;
  const buckets = Array.from({ length: 6 }, (_, i) => ({ t: TD + i * D, sources: 4, likely_suspected: 1, flows: 100 * (i + 1), blocked: 10 * i }));
  const change = { shown: true, days: 6, a: [TD, TD + 3 * D], b: [TD + 3 * D, TD + 6 * D] };
  const option = ui.threatActivityOption({ series: { unit: D, buckets }, change, kind: "flows" });
  assert.deepEqual(option.series.map((x) => [x.name, x.type]), [["Analysed flows", "bar"], ["Blocked flows", "bar"]]);
  assert.equal(option.yAxis.length, 1);
  // (an empty bucket draws no bar: null, WP11)
  assert.deepEqual(option.series[1].data.map((d) => d[1]), [null, 10, 20, 30, 40, 50]);
  assert.equal(option.xAxis.axisLabel.formatter(TD * 1000), "2026-12-01");
  drawn(option, ({ texts }) => {
    for (const t of ["Analysed flows", "Blocked flows", "first half", "second half", "flows"]) assert.ok(texts.includes(t), t);
  });
});

test("Threat IPs panel activity: sessions started, flagged sessions active (bars) and flows (a line, right axis); \"first flagged\" solid and \"first listed contact\" dashed, unlabelled in the chart (the key under it names them)", () => {
  const buckets = Array.from({ length: 12 }, (_, i) => ({ t: TD + i * 300, started: i % 3 === 0 ? 1 : 0, active: 1, flagged: i > 4 ? 1 : 0, flows: 10 + i, blocked: 0 }));
  const option = ui.sourceActivityOption({ activity: { step: 300, buckets }, firstFlagged: TD + 1500, firstListed: TD + 2100 });
  assert.deepEqual(option.series.map((x) => [x.name, x.type, x.yAxisIndex ?? 0]), [["Sessions started", "bar", 0], ["Flagged sessions active", "bar", 0], ["Flows", "line", 1]]);
  const ml = option.series[0].markLine;
  assert.equal(ml.label.show, false);
  assert.deepEqual(ml.data.map((d) => [d.name, d.xAxis, d.lineStyle.type]), [["first flagged", (TD + 1500) * 1000, "solid"], ["first listed contact", (TD + 2100) * 1000, "dashed"]]);
  assert.equal(ml.data[0].lineStyle.color, ml.data[1].lineStyle.color, "one neutral colour, told apart by the dash (as in the key)");
  drawn(option, ({ texts }) => {
    assert.deepEqual(texts.filter((t) => /first (flagged|listed)/.test(t)), [], "no marker text in the chart");
    for (const t of ["Sessions started", "Flagged sessions active", "Flows", "sessions", "flows"]) assert.ok(texts.includes(t), t);
  });
  // without markers: no markLine
  assert.equal(ui.sourceActivityOption({ activity: { step: 300, buckets } }).series[0].markLine, undefined);
});

/** Each bar series' drawn bars, laid out by ECharts (760 x 240 px): per series, per bucket, its height in px (0: none). */
function barHeights(option) {
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width: 760, height: 240 });
  try {
    c.setOption(option);
    const out = {};
    c.getModel().eachSeriesByType("bar", (s) => {
      const d = s.getData();
      out[s.name] = Array.from({ length: d.count() }, (_, i) => {
        const el = d.getItemGraphicEl(i);
        return el && el.shape && !el.invisible ? Math.abs(el.shape.height) : 0;
      });
    });
    return out;
  } finally { c.dispose(); }
}

test("Threat IPs activity charts keep the minimum bar rule (WP11): a count above 0 draws a bar at least MIN_BAR_PX tall, also beside counts thousands of times larger, and an empty bucket draws none", () => {
  assert.equal(ui.MIN_BAR_PX, 2);
  // a busy day: 7,000 flows and 2,000 source IPs an hour, one quiet hour (51 flows, 1 source IP, 1 blocked flow) and one empty
  const quiet = 3, empty = 4;
  const buckets = Array.from({ length: 24 }, (_, i) => ({ t: TD + i * H, sources: i === quiet ? 1 : i === empty ? 0 : 2000, likely_suspected: 0,
    flows: i === quiet ? 51 : i === empty ? 0 : 7000, blocked: i === quiet ? 1 : i === empty ? 0 : 300 }));
  const off = { shown: false, reason: "short", whole_days: 1, slack_s: 1800 };
  const seen = [];
  for (const kind of ["sources", "flows"]) {
    const bars = barHeights(ui.threatActivityOption({ series: { unit: H, buckets }, change: off, kind }));
    for (const [name, hs] of Object.entries(bars)) {
      const key = { "Active source IPs": "sources", "Analysed flows": "flows", "Blocked flows": "blocked" }[name];
      buckets.forEach((b, i) => {
        if (b[key] > 0) assert.ok(hs[i] >= ui.MIN_BAR_PX - 1e-9, `${kind}: ${name} at hour ${i} (${b[key]}) drawn ${hs[i]} px`);
        else assert.equal(hs[i], 0, `${kind}: ${name} at the empty hour ${i} drawn ${hs[i]} px`);
      });
      seen.push(`${name} ${hs[quiet].toFixed(2)} px`);
    }
  }
  assert.equal(seen.length, 3, seen.join("; "));
  // the panel's activity: one session started beside 300, an empty bucket
  const act = Array.from({ length: 12 }, (_, i) => ({ t: TD + i * 300, started: i === quiet ? 1 : i === empty ? 0 : 300, active: 1, flagged: i === quiet ? 1 : 0, flows: 10, blocked: 0 }));
  const panel = barHeights(ui.sourceActivityOption({ activity: { step: 300, buckets: act } }));
  act.forEach((b, i) => {
    if (b.started > 0) assert.ok(panel["Sessions started"][i] >= ui.MIN_BAR_PX - 1e-9, `panel: Sessions started at ${i} (${b.started}) drawn ${panel["Sessions started"][i]} px`);
    else assert.equal(panel["Sessions started"][i], 0, `panel: the empty bucket ${i} drawn`);
    assert.equal(panel["Flagged sessions active"][i] > 0, b.flagged > 0, `panel: Flagged sessions active at ${i}`);
  });
});

/** Every text the option draws, laid out by ECharts at width x height: its text and its box in the chart (px). */
function textBoxes(option, width, height) {
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width, height });
  try {
    c.setOption(option);
    const grid = c.getModel().getComponent("grid", 0).coordinateSystem.getRect();
    const boxes = c.getZr().storage.getDisplayList(true).filter((el) => el.style?.text && !el.invisible && !el.ignore).map((el) => {
      const b = el.getBoundingRect().clone();
      const m = el.getComputedTransform();
      if (m) b.applyTransform(m);
      return { text: el.style.text, x: b.x, y: b.y, w: b.width, h: b.height };
    });
    return { boxes, grid };
  } finally { c.dispose(); }
}
const boxesOverlap = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

test("Threat IPs activity charts: every text drawn lies inside the chart (an axis name was cut at the edge: \"likely or suspect\"), and the axis names, in their own line, overlap no legend entry; small and large counts, at the widths the tab gives them", () => {
  const small = (i) => ({ sources: 3 + (i % 5), likely_suspected: i % 7 === 0 ? 1 : 0, flows: 40 + i, blocked: i % 3 });
  const large = (i) => ({ sources: 3000 + i, likely_suspected: 500 + i, flows: 600000 + i, blocked: 20000 + i });
  const cases = [];
  for (const [size, f] of [["small", small], ["large", large]]) {
    const buckets = Array.from({ length: 48 }, (_, i) => ({ t: TD + i * H, ...f(i) }));
    const change = { shown: true, days: 2, a: [TD, TD + 86400], b: [TD + 86400, TD + 2 * 86400] };
    for (const kind of ["sources", "flows"]) {
      // the two charts side by side: about 600 px at 1280 px, 760 at 1600
      for (const w of [600, 760]) cases.push([`${kind} ${size} ${w} px`, ui.threatActivityOption({ series: { unit: H, buckets }, change, kind }), w, 240,
        kind === "sources" ? ["source IPs", "likely or suspected"] : ["flows"]]);
    }
    const act = Array.from({ length: 12 }, (_, i) => ({ t: TD + i * 300, started: size === "small" ? i % 3 === 0 ? 1 : 0 : 40 + i, active: 1, flagged: i > 4 ? 1 : 0,
      flows: size === "small" ? 10 + i : 60000 + i, blocked: 0 }));
    // the panel: 420 px at 1280 px, about 620 at 1600
    for (const w of [420, 620]) cases.push([`panel ${size} ${w} px`, ui.sourceActivityOption({ activity: { step: 300, buckets: act }, firstFlagged: TD + 1500 }), w, 200, ["sessions", "flows"]]);
  }
  for (const [name, option, w, h, names] of cases) {
    const { boxes, grid } = textBoxes(option, w, h);
    for (const n of names) assert.ok(boxes.some((b) => b.text === n), `${name}: the axis name ${n} is drawn`);
    const out = boxes.filter((b) => b.x < -0.5 || b.y < -0.5 || b.x + b.w > w + 0.5 || b.y + b.h > h + 0.5);
    assert.deepEqual(out.map((b) => `${b.text} at ${Math.round(b.x)}..${Math.round(b.x + b.w)} px`), [], `${name}: text cut at the chart's edge`);
    // above the plot: the legend's line, then the axis names' line; nothing there overlaps
    const top = boxes.filter((b) => b.y + b.h <= grid.y + 0.5 && !/^\d/.test(b.text));
    const pairs = top.flatMap((a, i) => top.slice(i + 1).filter((b) => boxesOverlap(a, b)).map((b) => `${a.text} / ${b.text}`));
    assert.deepEqual(pairs, [], `${name}: texts over the plot overlap`);
    assert.ok(names.every((n) => top.some((b) => b.text === n)), `${name}: the axis names are over the plot`);
  }
});
