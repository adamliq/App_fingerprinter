// Where the Network graph puts each always-shown label (OUTLIER and CLUSTER sessions, source IPs): right of its node, left,
// below or above. Labels are taken most important first (the higher z: OUTLIER and CLUSTER sessions, then source IPs; in the
// order given between equals), and each takes the side where it covers least: another label above all, then a node, then
// the outside of the graph's box (no text cut at its edge), then edges; between equals, right, then left, below, above. A
// label overlaps another only where every side does. Pure (no sigma.js here): the view hands over viewport pixels, measured
// by sigma.js, and sets each node's labelPos (graph.jsx).
//
// It runs on the page's main thread each time the view keeps still, so it does only the work the view needs: a label with no
// side inside the graph's box is out of sight and left as it is (it is placed when a later view shows it), and each side is
// tested only against the nodes, edges and labels in the grid cells (CELL px squares) its box lies on, not against all of
// them. Past PLACE_BUDGET units of work (a cell entry looked at or written), the labels not yet placed, the least important,
// stay right of their node.

export const LABEL_SIDES = ["right", "left", "below", "above"];
const PREFER = { right: 0, left: 12, below: 16, above: 16 };
// one label over another first; then a node under a label (its background hides the node); then text past the box's edge
// (per px²); then an edge under a label (its background hides that piece of the edge)
const COST = { label: 1e6, node: 1e4, outside: 100, edge: 10 };
const GAP = 2; // px kept between two labels
const CELL = 32; // px: the grid's squares
// the work allowed in one placement: 30 to 60 ms in headless Chromium on the test machine (up to about 95 ms the first time,
// before the code is compiled), where the first 0.4.1 placement took up to 0.85 s (a graph of 600 labels, 6,000 nodes and
// 10,000 edges all in view uses it up after about 240 labels; the demo's graphs use under 10%)
export const PLACE_BUDGET = 1e6;

const area = (a, b) => Math.max(0, Math.min(a.maxX, b.maxX) - Math.max(a.minX, b.minX)) * Math.max(0, Math.min(a.maxY, b.maxY) - Math.max(a.minY, b.minY));
// does the disc (x, y, r) reach into the box: its nearest point of the box is less than r away
const discHits = (b, x, y, r) => {
  const dx = x - Math.max(b.minX, Math.min(x, b.maxX)), dy = y - Math.max(b.minY, Math.min(y, b.maxY));
  return dx * dx + dy * dy < r * r;
};
// the part of the segment inside the box, as [t0, t1] along it (Liang-Barsky clipping), or null when it does not cross it;
// unrolled (no array per side): it runs for every edge near every label side
function clip(b, x1, y1, x2, y2) {
  let t0 = 0, t1 = 1;
  const dx = x2 - x1, dy = y2 - y1;
  const side = (p, q) => {
    if (p === 0) return q >= 0;
    const t = q / p;
    if (p < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; }
    return true;
  };
  if (!side(-dx, x1 - b.minX) || !side(dx, b.maxX - x1) || !side(-dy, y1 - b.minY) || !side(dy, b.maxY - y1)) return null;
  return t1 - t0 > 1e-9 ? [t0, t1] : null;
}
/** Does the segment cross the box. */
export function segmentHits(b, x1, y1, x2, y2) {
  let t0 = 0, t1 = 1;
  const dx = x2 - x1, dy = y2 - y1;
  let p = -dx, q = x1 - b.minX;
  if (p === 0) { if (q < 0) return false; } else { const t = q / p; if (p < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; } }
  p = dx; q = b.maxX - x1;
  if (p === 0) { if (q < 0) return false; } else { const t = q / p; if (p < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; } }
  p = -dy; q = y1 - b.minY;
  if (p === 0) { if (q < 0) return false; } else { const t = q / p; if (p < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; } }
  p = dy; q = b.maxY - y1;
  if (p === 0) { if (q < 0) return false; } else { const t = q / p; if (p < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; } }
  return t1 - t0 > 1e-9;
}
const outside = (b, width, height) => (b.maxX - b.minX) * (b.maxY - b.minY) - area(b, { minX: 0, minY: 0, maxX: width, maxY: height });

/**
 * labels: [{ key, x, y, z, boxes: { right, left, below, above } }], each box { minX, maxX, minY, maxY } relative to the
 * node's centre (sigma.js's nodeLabelBox; a side without a box is not used), z its importance (higher first); nodes:
 * [{ key, x, y, r }]; edges: [{ x1, y1, x2, y2 }]; width, height: the graph's box. All in viewport pixels.
 * Returns { sides: Map(key -> side) for every label with a side in the box (those past the budget: "right"), stats }.
 */
export function placeLabelsWithStats({ labels, nodes, edges, width, height }) {
  const view = { minX: 0, minY: 0, maxX: width, maxY: height };
  const stats = { labels: labels.length, in_view: 0, placed: 0, past_budget: 0, work: 0 };
  const sides = new Map();
  // the labels in sight, most important first (a stable sort: the order given between equals), each side's box in px
  const todo = [];
  labels.forEach((l) => {
    const cands = [];
    for (const side of LABEL_SIDES) {
      const rel = l.boxes?.[side];
      if (!rel) continue;
      const b = { minX: l.x + rel.minX, maxX: l.x + rel.maxX, minY: l.y + rel.minY, maxY: l.y + rel.maxY };
      cands.push({ side, b, g: { minX: b.minX - GAP, maxX: b.maxX + GAP, minY: b.minY - GAP, maxY: b.maxY + GAP } });
    }
    if (cands.some((c) => area(c.b, view) > 0)) todo.push({ l, cands });
  });
  todo.sort((a, b) => (b.l.z ?? 0) - (a.l.z ?? 0));
  stats.in_view = todo.length;
  if (!todo.length) return { sides, stats };

  // the grid over every box in sight
  const R = { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity };
  for (const { cands } of todo) for (const { g } of cands) {
    R.minX = Math.min(R.minX, g.minX); R.minY = Math.min(R.minY, g.minY); R.maxX = Math.max(R.maxX, g.maxX); R.maxY = Math.max(R.maxY, g.maxY);
  }
  const cols = Math.max(1, Math.ceil((R.maxX - R.minX) / CELL)), rows = Math.max(1, Math.ceil((R.maxY - R.minY) / CELL));
  const col = (x) => Math.min(cols - 1, Math.max(0, Math.floor((x - R.minX) / CELL)));
  const row = (y) => Math.min(rows - 1, Math.max(0, Math.floor((y - R.minY) / CELL)));
  let work = 0;
  // the cells an item lies on, as calls of visit(cell): a node's square around its disc; an edge's piece in each row of cells
  const nodeCellsOf = (n, visit) => {
    if (n.x + n.r < R.minX || n.x - n.r > R.maxX || n.y + n.r < R.minY || n.y - n.r > R.maxY) return;
    const c0 = col(n.x - n.r), c1 = col(n.x + n.r);
    for (let r = row(n.y - n.r), r1 = row(n.y + n.r); r <= r1; r++) for (let c = c0; c <= c1; c++) visit(r * cols + c);
  };
  const edgeCellsOf = (e, visit) => {
    const t = clip(R, e.x1, e.y1, e.x2, e.y2);
    if (!t) return;
    const dx = e.x2 - e.x1, dy = e.y2 - e.y1;
    const ax = e.x1 + dx * t[0], ay = e.y1 + dy * t[0], bx = e.x1 + dx * t[1], by = e.y1 + dy * t[1];
    const y0 = Math.min(ay, by), y1 = Math.max(ay, by);
    for (let r = row(y0), r1 = row(y1); r <= r1; r++) {
      let xa = Math.min(ax, bx), xb = Math.max(ax, bx);
      if (dy !== 0) {
        const lo = Math.max(y0, R.minY + r * CELL), hi = Math.min(y1, R.minY + (r + 1) * CELL);
        const xl = e.x1 + (lo - e.y1) * dx / dy, xh = e.x1 + (hi - e.y1) * dx / dy;
        xa = Math.min(xl, xh); xb = Math.max(xl, xh);
      }
      for (let c = col(xa - 1e-6), c1 = col(xb + 1e-6); c <= c1; c++) visit(r * cols + c);
    }
  };
  // items by cell, packed: the items of cell k are list[start[k]] .. list[start[k + 1] - 1] (the cells found once, then sorted)
  // (null past the budget: so many items in sight that no label is placed)
  const pack = (items, cellsOf) => {
    let cell = new Int32Array(1024), item = new Int32Array(1024), m = 0, i = 0;
    const visit = (k) => {
      if (m === cell.length) { const c2 = new Int32Array(2 * m), i2 = new Int32Array(2 * m); c2.set(cell); i2.set(item); cell = c2; item = i2; }
      cell[m] = k; item[m++] = i;
    };
    for (; i < items.length; i++) { cellsOf(items[i], visit); if (work + m > PLACE_BUDGET) { work += m; return null; } }
    const start = new Int32Array(cols * rows + 1);
    for (let j = 0; j < m; j++) start[cell[j] + 1]++;
    for (let k = 0; k < cols * rows; k++) start[k + 1] += start[k];
    const list = new Int32Array(m), fill = start.slice(0, cols * rows);
    for (let j = 0; j < m; j++) list[fill[cell[j]]++] = item[j];
    work += m;
    return { start, list };
  };
  const N = pack(nodes, nodeCellsOf), E = N && pack(edges, edgeCellsOf);
  if (!E) {
    for (const { l } of todo) sides.set(l.key, "right");
    stats.past_budget = todo.length;
    stats.work = work;
    return { sides, stats };
  }
  const nx = new Float64Array(nodes.length), ny = new Float64Array(nodes.length), nr = new Float64Array(nodes.length), index = new Map();
  nodes.forEach((n, i) => { nx[i] = n.x; ny[i] = n.y; nr[i] = n.r; index.set(n.key, i); });
  const ex0 = new Float64Array(edges.length), ex1 = new Float64Array(edges.length), ey0 = new Float64Array(edges.length), ey1 = new Float64Array(edges.length);
  edges.forEach((e, i) => { ex0[i] = Math.min(e.x1, e.x2); ex1[i] = Math.max(e.x1, e.x2); ey0[i] = Math.min(e.y1, e.y2); ey1[i] = Math.max(e.y1, e.y2); });
  const labelCells = new Array(cols * rows); // the labels placed so far (few: lists)

  // each item once per side looked at (the stamp of the side that last saw it)
  const nodeSeen = new Int32Array(nodes.length), edgeSeen = new Int32Array(edges.length), labelSeen = new Int32Array(todo.length);
  let stamp = 0;
  const placed = [];
  for (const { l, cands } of todo) {
    if (work > PLACE_BUDGET) { sides.set(l.key, "right"); stats.past_budget++; continue; }
    let best = null;
    const own = index.has(l.key) ? index.get(l.key) : -1;
    for (const { side, b, g } of cands) {
      // added up in this order (labels, nodes, the outside, edges), as a plain loop over every item would
      let cost = PREFER[side];
      const c0 = col(b.minX), c1 = col(b.maxX), r0 = row(b.minY), r1 = row(b.maxY);
      // the labels placed before it, in their order
      stamp++;
      const over = [];
      for (let r = row(g.minY), rg = row(g.maxY); r <= rg; r++) for (let c = col(g.minX), cg = col(g.maxX); c <= cg; c++) {
        const list = labelCells[r * cols + c];
        if (!list) continue;
        work += list.length;
        for (const i of list) if (labelSeen[i] !== stamp) { labelSeen[i] = stamp; if (area(g, placed[i]) > 0) over.push(i); }
      }
      over.sort((x, y) => x - y);
      for (const i of over) cost += COST.label * (1 + area(g, placed[i]));
      // then nodes and edges, as long as the side can still beat the best so far
      stamp++;
      if (!best || cost < best.cost) nodes: for (let r = r0; r <= r1; r++) for (let c = c0; c <= c1; c++) {
        const k = r * cols + c, s1 = N.start[k + 1];
        work += s1 - N.start[k];
        for (let j = N.start[k]; j < s1; j++) {
          const i = N.list[j];
          if (nodeSeen[i] === stamp) continue;
          nodeSeen[i] = stamp;
          if (i === own) continue;
          const x = nx[i], y = ny[i], rad = nr[i];
          if (x + rad > b.minX && x - rad < b.maxX && y + rad > b.minY && y - rad < b.maxY && discHits(b, x, y, rad)) {
            cost += COST.node;
            if (best && cost >= best.cost) break nodes;
          }
        }
      }
      cost += COST.outside * outside(b, width, height);
      stamp++;
      if (!best || cost < best.cost) {
        edges: for (let r = r0; r <= r1; r++) for (let c = c0; c <= c1; c++) {
          const k = r * cols + c, s1 = E.start[k + 1];
          work += s1 - E.start[k];
          for (let j = E.start[k]; j < s1; j++) {
            const i = E.list[j];
            if (edgeSeen[i] === stamp) continue;
            edgeSeen[i] = stamp;
            if (ex1[i] >= b.minX && ex0[i] <= b.maxX && ey1[i] >= b.minY && ey0[i] <= b.maxY) {
              const e = edges[i];
              if (segmentHits(b, e.x1, e.y1, e.x2, e.y2)) {
                cost += COST.edge;
                if (best && cost >= best.cost) break edges;
              }
            }
          }
        }
      }
      if (!best || cost < best.cost) best = { side, cost, box: b };
    }
    if (!best) continue;
    for (let r = row(best.box.minY); r <= row(best.box.maxY); r++) for (let c = col(best.box.minX); c <= col(best.box.maxX); c++) {
      const k = r * cols + c;
      (labelCells[k] || (labelCells[k] = [])).push(placed.length);
      work++;
    }
    placed.push(best.box);
    sides.set(l.key, best.side);
    stats.placed++;
  }
  stats.work = work;
  return { sides, stats };
}

/** The sides alone (placeLabelsWithStats). */
export const placeLabels = (args) => placeLabelsWithStats(args).sides;
