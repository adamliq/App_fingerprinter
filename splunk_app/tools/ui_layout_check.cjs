#!/usr/bin/env node
// npm run check:layout - what a real browser draws for four display problems seen in the 0.4.0 screenshots, measured on the
// demo data at 1600 and 1280 px wide (and in the dark theme at 1600). A developer check, not part of npm test (which needs
// node only): it needs Playwright and its Chromium (require("playwright"); install with
// `npm i -g playwright && npx playwright install chromium` where they are missing), and python3 for the demo sessions.
//
// It builds nothing. It serves a built page folder (default: fortiprint/appserver/static/pages, what npm run build wrote)
// on 127.0.0.1 as Splunk Web's page template loads it (window.$C set; nothing reaches Splunk: every other URL answers 404),
// with two additions to fortiprint.js that hand the check the page's chart objects (window.__fpCharts) and its graph
// renderer (window.__fpSigma), and nothing else changed. It loads the demo sessions (the seed-7 demo logs of
// `python3 -m fortiprint synth`, exported with `python3 -m fortiprint export` and cached beside them) with the page's own
// file inputs, builds the baseline, auto-tunes, applies, loads the live day and analyses, then measures:
//   1. the similarity histograms (Overview, and the two on Vector DB): every bin that holds sessions has a drawn bar at least
//      2 px tall, an empty bin draws nothing, and the tooltip of each one-session bin and of the tallest bin gives the real
//      count (the counts are read from the page's stored run and tuning result, not from the chart);
//   2. the Anomalies table with the top session open: at 1600 px every column is in its box (no sideways scrolling, no cell
//      cut); at any width where the table is wider than its box, the scroll hint is shown, and where it is not, no hint. The
//      same rules apply to every table measured (tableAt): the Patterns tab's library and the drill-down of its pattern
//      with the most sessions (0.5.0);
//   3. every Settings field (with each data source shown): its placeholder and its value fit inside the field (the text's
//      width, measured with the field's own font, against the field's inner width less the number field's spin buttons and
//      the select's arrow);
//   4. the Sessions over time chart: no threshold label is drawn over a session mark, and the threshold key is shown; the
//      Network graph's always-shown labels (OUTLIER, CLUSTER, source IPs), in both the "Anomalous source IPs" and the "All
//      source IPs" scope: each has a background (an edge under it does not run through its text), none hides a node under
//      that background, no node is drawn over a label's text, none is cut at the graph's edge; in the first scope no two
//      overlap (in the second, 56 labels on the demo's 50 source IPs, overlaps are counted, not judged: not every label has
//      a free side); the nodes and edges a label lies on are counted, not judged;
//   5. the Threat IPs tab (0.5.0): its nine tiles (no text cut, every tile inside the row of tiles, which wraps rather than
//      scroll), the source table (Show All) with the first source IP's panel open beside it, the panel's sessions and its
//      box (nothing in it wider than the panel), and Listed and rare addresses with the first address's hits open, each
//      table by the rules of 2; its charts (Source IPs over time, Flows over time, the panel's activity): every text drawn
//      inside the chart's box, and no two texts over the plot (the legend, the axis names) overlapping; the panel scrolled
//      back to its top before the screenshot, its heading (the source IP) inside its box;
//   6. Threat IPs' External scope (0.5.0, the user's answer "full external rows"): in a second page (its own storage), the
//      demo logs with the opt-in inbound scenario (`python3 -m fortiprint synth --inbound`, exported with --sources all, so
//      the baseline and the live day hold external source IPs), the same build, tune and analyse; then scope External, Show
//      All, the first external source IP's panel open: the inbound columns (Permitted / blocked, After a block, Internal
//      targets, Services, Seen) all drawn with a value in every row, every row an external source IP and at most 3 lines of
//      text tall (the table is drawn at its narrowest beside the panel), the panel's Inbound line, and the tiles, tables,
//      panel and charts by the rules of 2 and 5, at the same three widths and themes;
//   7. the Campaigns tab, This run (0.5.0, measured before Threat IPs): the list (nine columns), the first campaign's detail
//      with its member sessions and addresses, each table by the rules of 2, and both timelines (the run's, the campaign's
//      source IPs) with every text drawn inside the chart and no two texts over the plot overlapping;
//   8. the Campaigns tab, Across days (0.5.0, WP5): the seeded 30-day campaign history (test/fixtures/history_30d.json,
//      written into the page's storage as value:campaign_history once the demo is analysed): the list (its 40 campaigns,
//      nine columns), the timeline over its 30 UTC days with the baseline rebuild of 2026-11-16 marked under its day, and
//      the first campaign's detail (its member sessions and addresses, its source IPs over the days), by the rules of 7.
//   9. threat intel (0.5.0, WP8): in a third page (its own storage), a raw-log run: the demo's baseline sessions, Build, then
//      the typed list of the acceptance entered in Settings → Threat intelligence and saved, then the demo's raw live log and
//      three planted lines (permitted 443/tcp flows from 10.10.1.16, which has no live session, to 203.0.113.77; written at
//      run time beside the log) loaded together, and Analyse; on Threat IPs, Show All: tile 7 (Threat intel) with a count,
//      the coverage of the whole load, no text cut; the Intel column drawn with a value in every row and at least one listed
//      badge; the contact-only row 10.10.1.16 (no analysed session, its listing in the Intel cell) with its panel open beside
//      the table; the tiles, the table and the panel by the rules of 2 and 5; then the Network graph: the listed peers'
//      nodes with their ring drawn (pixels on the ring canvas) and the legend's "listed by threat intel" key; at the same
//      three widths and themes.
// Exits 0 when every case passes, 1 when one fails, 2 when it cannot run.
//
// usage: node tools/ui_layout_check.cjs [pages folder] [--json result.json] [--shots folder] [--scale 2]
// The measurement functions are exported for scripts that drive Splunk Web itself (require this file).
"use strict";
const http = require("http");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");

const HIST = [
  { label: "Histogram of nearest-neighbour similarity", tab: "Overview", from: "run", key: "score_hist" },
  { label: "Histogram of leave-one-out similarity", tab: "Vector DB", from: "tune", key: "loo_hist" },
  { label: "Histogram of similarity across source IPs", tab: "Vector DB", from: "tune", key: "cross_hist" },
];
const TIMELINE = "Scatter of session similarity over time";
const MIN_BAR = 2; // px: a bar this tall is seen at 1x
const SPIN_FALLBACK = 15, ARROW = 24; // px: Chromium's number spin buttons (calibrated at run time) and a select's arrow

/** fortiprint.js with the chart instances and the graph renderer handed to window (for the check only). */
function patchBundle(text) {
  let charts = 0, sigma = 0;
  const out = text
    // (minified names: letters, digits, _ and $)
    .replace(/let ([\w$]+)=([\w$]+)\(([\w$]+)\.current,null,\{renderer:"canvas"\}\);/g, (m, v, f, r) => {
      charts++;
      return `let ${v}=${f}(${r}.current,null,{renderer:"canvas"});(window.__fpCharts||(window.__fpCharts=[])).push(${v});`;
    })
    .replace(/([\w$]+)=new ([\w$]+)\(([\w$]+),([\w$]+)\.current,\{primitives:/g, (m, v, c, g, r) => {
      sigma++;
      return `${v}=window.__fpSigma=new ${c}(${g},${r}.current,{primitives:`;
    });
  if (charts !== 1 || sigma !== 1) throw new Error(`ui_layout_check: cannot hand over the chart or graph objects (chart init found ${charts} times, graph renderer ${sigma} times)`);
  return out;
}

// ---- measurements (each takes a Playwright page showing the FortiPrint page) ----

/** The stored run and tuning result of the page's database (the truth the charts are drawn from). */
const stored = (page) => page.evaluate(async () => {
  const names = indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name).filter((n) => n?.startsWith("fortiprint")) : [];
  const out = { databases: names, run: null, tune: null };
  for (const name of names) {
    const db = await new Promise((res, rej) => { const q = indexedDB.open(name); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    if (!db.objectStoreNames.contains("kv")) { db.close(); continue; }
    const get = (k) => new Promise((res, rej) => { const q = db.transaction("kv").objectStore("kv").get(k); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    const run = await get("value:run"), tune = await get("value:tune");
    db.close();
    if (run || tune) { out.db = name; out.run = run ? { score_hist: run.score_hist, anomalies: run.anomalies.map((a) => [a.entity, a.nn_score]), thresholds: run.thresholds } : null; out.tune = tune ? { loo_hist: tune.loo_hist, cross_hist: tune.cross_hist } : null; break; }
  }
  return out;
});

/** The histograms shown now: each bin's stored count, the drawn bar's height, and the tooltip of the one-session and tallest bins. */
async function histograms(page, truth) {
  const shown = await page.evaluate((labels) => labels.filter((l) => (window.__fpCharts || []).some((c) => !c.isDisposed() && c.getDom().isConnected && c.getDom().getAttribute("aria-label") === l)), HIST.map((h) => h.label));
  const out = [];
  for (const h of HIST.filter((x) => shown.includes(x.label))) {
    const hist = truth[h.from]?.[h.key];
    const r = await page.evaluate(async ({ label, hist }) => {
      const c = window.__fpCharts.find((x) => !x.isDisposed() && x.getDom().isConnected && x.getDom().getAttribute("aria-label") === label);
      const series = c.getModel().getSeriesByIndex(0);
      const data = series.getData();
      const yAxis = c.getModel().getComponent("yAxis", 0);
      const n = hist.counts.length, w = (hist.hi - hist.lo) / n;
      const drawn = (i) => {
        const el = data.getItemGraphicEl(i);
        if (!el || el.invisible || el.ignore || !el.shape) return 0;
        const b = el.getBoundingRect().clone();
        const m = el.getComputedTransform();
        if (m) b.applyTransform(m);
        return Number(b.height.toFixed(2));
      };
      // A re-render of the page (a toast, a worker reply) can reset the chart and hide its tooltip between showTip and the
      // read; that gives no box at all (null). Read up to three times when there is no box; a box with the wrong text fails.
      const tip = async (i) => {
        let text = null;
        for (let attempt = 0; attempt < 3 && text === null; attempt++) {
          c.dispatchAction({ type: "showTip", seriesIndex: 0, dataIndex: i });
          await new Promise((res) => setTimeout(res, 80 + attempt * 120));
          const box = [...c.getDom().querySelectorAll("div")].find((d) => /similarity/.test(d.innerText || "") && getComputedStyle(d).position === "absolute" && d.offsetParent !== null);
          text = box ? box.innerText.replace(/\s+/g, " ").trim() : null;
          c.dispatchAction({ type: "hideTip" });
        }
        return text;
      };
      const bins = hist.counts.map((count, i) => ({ i, lo: Number((hist.lo + i * w).toFixed(3)), hi: Number((hist.lo + (i + 1) * w).toFixed(3)), count, drawn_px: drawn(i) }));
      const max = Math.max(...hist.counts);
      for (const b of bins) if (b.count === 1 || (b.count === max && max > 0)) b.tooltip = await tip(b.i);
      return { label, y_axis: { type: yAxis.option.type, min: yAxis.option.min ?? null }, plot_height: c.getModel().getComponent("grid", 0).coordinateSystem.getRect().height, bins };
    }, { label: h.label, hist });
    const nonEmpty = r.bins.filter((b) => b.count > 0), empty = r.bins.filter((b) => !(b.count > 0));
    r.nonempty_bins = nonEmpty.length;
    r.one_session_bins = r.bins.filter((b) => b.count === 1).map(({ lo, hi, drawn_px, tooltip }) => ({ lo, hi, drawn_px, tooltip }));
    r.min_nonempty_px = nonEmpty.length ? Math.min(...nonEmpty.map((b) => b.drawn_px)) : null;
    r.invisible_nonempty = nonEmpty.filter((b) => b.drawn_px < MIN_BAR).map(({ lo, hi, count, drawn_px }) => ({ lo, hi, count, drawn_px }));
    r.drawn_empty = empty.filter((b) => b.drawn_px > 0).map(({ lo, hi, drawn_px }) => ({ lo, hi, drawn_px }));
    const tipOk = (b) => typeof b.tooltip === "string" && new RegExp(`^${b.count} session${b.count === 1 ? "" : "s"}\\b`).test(b.tooltip);
    r.bad_tooltips = r.bins.filter((b) => "tooltip" in b && !tipOk(b)).map(({ lo, hi, count, tooltip }) => ({ lo, hi, count, tooltip }));
    r.bins = r.bins.filter((b) => b.count > 0 || b.drawn_px > 0); // the empty bins that draw nothing are left out of the record
    out.push(r);
  }
  return out;
}

/** The Sessions over time chart: each threshold label drawn in the chart against the session marks, and the threshold key. */
const timeline = (page) => page.evaluate((label) => {
  const c = (window.__fpCharts || []).find((x) => !x.isDisposed() && x.getDom().isConnected && x.getDom().getAttribute("aria-label") === label);
  if (!c) return { present: false };
  const grid = c.getModel().getComponent("grid", 0).coordinateSystem.getRect();
  const rectOf = (el) => { const b = el.getBoundingRect().clone(); const m = el.getComputedTransform(); if (m) b.applyTransform(m); return { x: b.x, y: b.y, w: b.width, h: b.height }; };
  const texts = c.getZr().storage.getDisplayList(true).filter((el) => (el.type === "text" || el.type === "tspan") && /threshold/i.test(el.style?.text || "") && !el.invisible && !el.ignore)
    .map((el) => ({ text: el.style.text, box: rectOf(el) }));
  const marks = [];
  c.getModel().eachSeries((s, si) => {
    const size = Number(s.get("symbolSize")) || 6;
    const d = s.getData();
    for (let i = 0; i < d.count(); i++) {
      const v = s.option.data[i]?.value;
      if (!v) continue;
      const p = c.convertToPixel({ seriesIndex: si }, v);
      marks.push({ series: s.name, entity: s.option.data[i].entity, x: p[0], y: p[1], r: size / 2 });
    }
  });
  const hits = (b, m) => m.x + m.r > b.x && m.x - m.r < b.x + b.w && m.y + m.r > b.y && m.y - m.r < b.y + b.h;
  const dist = (b, m) => Math.max(0, Math.hypot(Math.max(b.x - m.x, 0, m.x - (b.x + b.w)), Math.max(b.y - m.y, 0, m.y - (b.y + b.h))) - m.r);
  const labels = texts.map((t) => ({ ...t, in_plot: t.box.x < grid.x + grid.width && t.box.x + t.box.w > grid.x && t.box.y < grid.y + grid.height && t.box.y + t.box.h > grid.y,
    marks_covered: marks.filter((m) => hits(t.box, m)).length, nearest_mark_px: marks.length ? Number(Math.min(...marks.map((m) => dist(t.box, m))).toFixed(1)) : null }));
  // the key outside the chart (0.4.1): a legend line naming the threshold, below the chart's box
  const card = c.getDom().closest(".fp-card");
  const keys = card ? [...card.querySelectorAll(".fp-legend .k")].map((k) => {
    const b = k.getBoundingClientRect();
    return { text: k.innerText.trim(), shown: b.width > 0 && b.height > 0 && getComputedStyle(k).visibility === "visible", below_chart: b.top >= c.getDom().getBoundingClientRect().bottom - 1 };
  }) : [];
  return { present: true, grid, marks: marks.length, labels, keys };
}, TIMELINE);

/**
 * A table (DataTable's .fp-table-wrap, the first one `selector` names or holds): its box against its width, each column
 * header in view or not, cut cells, and the scroll hint over it (the .fp-scroll-hint just before the box). panel: the
 * selector of the split layout's panel beside it (its width and title), for a table with one.
 */
const tableAt = (page, selector, { panel = null } = {}) => page.evaluate(({ selector, panel }) => {
  const at = document.querySelector(selector);
  const wrap = at?.matches(".fp-table-wrap") ? at : at?.querySelector(".fp-table-wrap");
  if (!wrap) return { present: false };
  const wb = wrap.getBoundingClientRect();
  const heads = [...wrap.querySelectorAll("thead th")].map((th) => {
    const b = th.getBoundingClientRect();
    return { text: th.innerText.replace(/[▲▼]/g, "").trim(), left: Math.round(b.left - wb.left), width: Math.round(b.width), in_view: b.left >= wb.left - 1 && b.right <= wb.right + 1, cut: th.scrollWidth > th.clientWidth + 1 };
  });
  const cells = [];
  wrap.querySelectorAll("tbody tr").forEach((tr, ri) => tr.querySelectorAll("td").forEach((td, ci) => {
    if (td.scrollWidth > td.clientWidth + 1) cells.push({ row: ri, column: heads[ci]?.text, scrollWidth: td.scrollWidth, clientWidth: td.clientWidth });
  }));
  const prev = wrap.previousElementSibling;
  const hint = prev?.matches(".fp-scroll-hint") ? prev : null;
  const hb = hint?.getBoundingClientRect();
  const hintShown = !!hint && hb.width > 0 && hb.height > 0 && getComputedStyle(hint).visibility !== "hidden" && Number(getComputedStyle(hint).opacity) > 0.5;
  const side = panel ? document.querySelector(panel) : null;
  return { present: true, window_width: innerWidth, scrollWidth: wrap.scrollWidth, clientWidth: wrap.clientWidth, overflows: wrap.scrollWidth > wrap.clientWidth + 1,
    out_of_view: heads.filter((h) => !h.in_view).map((h) => h.text), heads, cut_cells: cells, hint: hint ? { shown: hintShown, text: hint.innerText.trim() } : null,
    rows: wrap.querySelectorAll("tbody tr").length,
    panel: side ? { width: Math.round(side.getBoundingClientRect().width), title: side.querySelector("h2")?.innerText.trim() || null } : null };
}, { selector, panel });

/**
 * Threat IPs' tiles (0.5.0): each tile's box against the row of tiles, and each part (label, value, note) against its tile:
 * cut (wider than its box, or out of the tile), the rows the tiles take.
 */
const threatTiles = (page) => page.evaluate(() => {
  const box = document.querySelector(".fp-threat-tiles");
  if (!box) return { present: false };
  const bb = box.getBoundingClientRect();
  const tiles = [...box.querySelectorAll(":scope > .fp-tile")].map((t) => {
    const r = t.getBoundingClientRect();
    const parts = [...t.querySelectorAll(":scope > .label, :scope > .value, :scope > .note")].map((p) => {
      const pr = p.getBoundingClientRect();
      return { part: p.className, text: p.innerText.trim(), cut: p.scrollWidth > p.clientWidth + 1 || pr.right > r.right + 0.5 || pr.left < r.left - 0.5 || pr.bottom > r.bottom + 0.5 };
    });
    return { label: t.querySelector(":scope > .label")?.innerText.trim() || null, top: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height),
      inside: r.left >= bb.left - 0.5 && r.right <= bb.right + 0.5, cut: parts.filter((x) => x.cut).map((x) => `${x.part}: ${x.text}`) };
  });
  const tops = [...new Set(tiles.map((t) => t.top))];
  return { present: true, width: Math.round(bb.width), overflows: box.scrollWidth > box.clientWidth + 1, tiles: tiles.length, rows: tops.length,
    per_row: tops.map((y) => tiles.filter((t) => t.top === y).length), detail: tiles };
});
/** A split layout's panel (0.5.0, Threat IPs): its width against what it holds (nothing in it is to be scrolled to sideways). */
const panelBox = (page, selector) => page.evaluate((selector) => {
  const p = document.querySelector(selector);
  if (!p) return { present: false };
  const wide = [...p.querySelectorAll("*")].filter((el) => el.offsetParent !== null && !el.closest(".fp-table-wrap") && el.getBoundingClientRect().right > p.getBoundingClientRect().right - parseFloat(getComputedStyle(p).paddingRight) + 1)
    .map((el) => `${el.localName}.${el.className || ""}: ${(el.innerText || "").trim().slice(0, 40)}`);
  return { present: true, width: Math.round(p.getBoundingClientRect().width), title: p.querySelector("h2")?.innerText.trim() || null,
    overflows: p.scrollWidth > p.clientWidth + 1, wider_than_panel: wide.slice(0, 6) };
}, selector);
/**
 * The Threat IPs tab's charts (0.5.0, WP3b fix round): every text each draws (legend, axis names and labels, the halves'
 * names), its box in the chart against the chart's size, and the texts over the plot that overlap (an axis name was cut at
 * the canvas edge, "likely or suspect", which no table or tile measure saw).
 */
const THREAT_CHARTS = /^(Source IPs over time|Flows over time|Activity of )/;
const chartTexts = (page, charts = THREAT_CHARTS) => page.evaluate((src) => {
  const re = new RegExp(src);
  return (window.__fpCharts || []).filter((c) => !c.isDisposed() && c.getDom().isConnected && re.test(c.getDom().getAttribute("aria-label") || "")).map((c) => {
    const w = c.getWidth(), h = c.getHeight();
    const grid = c.getModel().getComponent("grid", 0)?.coordinateSystem?.getRect();
    const boxes = c.getZr().storage.getDisplayList(true).filter((el) => el.style?.text && !el.invisible && !el.ignore).map((el) => {
      const b = el.getBoundingRect().clone();
      const m = el.getComputedTransform();
      if (m) b.applyTransform(m);
      return { text: String(el.style.text), x: Math.round(b.x * 10) / 10, y: Math.round(b.y * 10) / 10, w: Math.round(b.width * 10) / 10, h: Math.round(b.height * 10) / 10 };
    });
    const out = boxes.filter((b) => b.x < -0.5 || b.y < -0.5 || b.x + b.w > w + 0.5 || b.y + b.h > h + 0.5);
    const top = grid ? boxes.filter((b) => b.y + b.h <= grid.y + 0.5 && !/^\d/.test(b.text)) : [];
    const hit = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
    const overlaps = top.flatMap((a, i) => top.slice(i + 1).filter((b) => hit(a, b)).map((b) => `${a.text} / ${b.text}`));
    return { label: (c.getDom().getAttribute("aria-label") || "").split(":")[0], width: w, height: h, texts: boxes.length,
             cut: out.map((b) => `${b.text} at ${b.x}..${Math.round((b.x + b.w) * 10) / 10} x ${b.y}..${Math.round((b.y + b.h) * 10) / 10} px`), overlaps,
             top: top.map((b) => `${b.text} ${b.x},${b.y} ${b.w}x${b.h}`) };
  });
}, charts.source);
/** The Threat IPs tab's tables (0.5.0): [name, key, selector, the panel beside it]. */
const THREAT_TABLES = [["Threat IPs source table", "threats_sources", '.fp-table-wrap:has(> table[aria-label="Source IPs"])', "[data-split-panel]"],
  ["Threat IPs panel sessions", "threats_sessions", '.fp-table-wrap:has(> table[aria-label^="Sessions of"])', null],
  ["Listed and rare addresses", "threats_addresses", '.fp-table-wrap:has(> table[aria-label="Listed and rare addresses"])', null],
  ["Listed and rare addresses hits", "threats_hits", '.fp-table-wrap:has(> table[aria-label^="Hits of"])', null]];

/** Threat IPs' External scope (0.5.0, WP3c): the columns that fit inbound traffic, which only that scope shows. */
const EXTERNAL_COLUMNS = ["Permitted / blocked", "After a block", "Internal targets", "Services", "Seen (UTC)"];
const SOURCE_TABLE = THREAT_TABLES[0][2];
/**
 * The source table in the External scope: the scope pressed, each inbound column's header (found, its width, in view)
 * and whether every row has a value in it, the rows that are no external source IP, and the panel's Inbound line.
 */
const externalScope = (page) => page.evaluate(({ table, columns }) => {
  const wrap = document.querySelector(table);
  const pressed = document.querySelector('[aria-label="Source IPs counted"] button[aria-pressed="true"]')?.textContent || null;
  if (!wrap) return { present: false, pressed };
  const wb = wrap.getBoundingClientRect();
  // a header's words, without its help mark ("?") and sort arrow
  const heads = [...wrap.querySelectorAll("thead th")].map((th) => {
    const c = th.cloneNode(true);
    c.querySelectorAll(".fp-help").forEach((x) => x.remove());
    return c.textContent.replace(/[\u25b2\u25bc]/g, "").replace(/\s+/g, " ").trim();
  });
  const rows = [...wrap.querySelectorAll("tbody tr[data-row-key]")];
  const cols = columns.map((name) => {
    const i = heads.indexOf(name);
    if (i < 0) return { name, found: false };
    const b = wrap.querySelectorAll("thead th")[i].getBoundingClientRect();
    const empty = rows.filter((tr) => !(tr.children[i]?.innerText || "").trim()).map((tr) => tr.getAttribute("data-row-key"));
    return { name, found: true, width: Math.round(b.width), in_view: b.left >= wb.left - 1 && b.right <= wb.right + 1, empty_rows: empty,
             first: (rows[0]?.children[i]?.innerText || "").replace(/\s+/g, " ").trim() };
  });
  const notExternal = rows.filter((tr) => ![...tr.querySelectorAll(".fp-tag")].some((t) => t.textContent === "external")).map((tr) => tr.getAttribute("data-row-key"));
  // each row's height in lines of text (fix round, WP3c-R1): per cell, the distinct line boxes of its text, the tallest cell
  // giving the row's. The table is drawn at its narrowest beside the panel; a Seen date-time broken at every space made
  // each row five lines tall, and six rows no longer fitted the table's 640 px.
  const linesOf = (td) => {
    const tops = [];
    const walk = document.createTreeWalker(td, NodeFilter.SHOW_TEXT);
    for (let n = walk.nextNode(); n; n = walk.nextNode()) {
      if (!n.textContent.trim()) continue;
      const rg = document.createRange();
      rg.selectNodeContents(n);
      for (const b of rg.getClientRects()) if (b.width > 0 && b.height > 0) tops.push([b.top, b.height]);
    }
    tops.sort((a, b) => a[0] - b[0]);
    let lines = 0, at = -Infinity;
    for (const [top, h] of tops) if (top >= at + 0.6 * h) { lines++; at = top; }
    return lines;
  };
  const rowLines = rows.map((tr) => {
    const per = [...tr.children].map(linesOf);
    const most = Math.max(0, ...per);
    return { key: tr.getAttribute("data-row-key"), lines: most, height: Math.round(tr.getBoundingClientRect().height), tallest: heads[per.indexOf(most)] || null };
  });
  const panel = document.querySelector("[data-split-panel]");
  const dts = panel ? [...panel.querySelectorAll("dt")] : [];
  const inbound = dts.find((d) => d.textContent.trim() === "Inbound");
  return { present: true, pressed, heads, rows: rows.length, columns: cols, not_external: notExternal, row_lines: rowLines,
           panel: panel ? { title: panel.querySelector("h2")?.innerText.trim() || null, inbound: inbound ? inbound.nextElementSibling?.innerText.trim() || "" : null } : null };
}, { table: SOURCE_TABLE, columns: EXTERNAL_COLUMNS });
/** The External source table's rows: at most this many lines of text each (WP3c-R1). */
const MAX_ROW_LINES = 3;

/**
 * The split layout's panel back at its top, and the page (fix round, WP3c-R4). The three cases share one page, and the
 * panel is sticky with a scroll box of its own: a case's scroll to the panel's activity chart stayed for the next case,
 * whose screenshot then began below the panel's heading and buttons.
 */
const panelToTop = (page) => page.evaluate(() => {
  const p = document.querySelector("[data-split-panel]");
  if (p) p.scrollTop = 0;
  window.scrollTo(0, 0);
});
/** The panel's heading (the source IP) inside the panel's box, not scrolled away: measured just before a screenshot. */
const panelHeading = (page) => page.evaluate(() => {
  const p = document.querySelector("[data-split-panel]"), h = p?.querySelector("h2");
  if (!p || !h) return { present: false };
  const pb = p.getBoundingClientRect(), hb = h.getBoundingClientRect();
  return { present: true, title: h.innerText.trim(), scroll_top: Math.round(p.scrollTop), in_view: hb.top >= pb.top - 1 && hb.bottom <= pb.bottom + 1 };
});

/** The Anomalies table (tableAt) with its session panel. */
const anomaliesTable = (page) => tableAt(page, ".fp-grid.split > .fp-card:first-child", { panel: ".fp-grid.split > .fp-card:nth-child(2)" });
/** The Patterns tab's tables: the library, and the drill-down of one pattern (0.5.0). */
const PATTERN_TABLES = [["Pattern library", "patterns_library", '.fp-table-wrap:has(> table[aria-label="Pattern library"])'],
  ["Pattern drill-down", "patterns_drill", '.fp-table-wrap:has(> table[aria-label^="Sessions with"])']];

/**
 * The Campaigns tab, This run (0.5.0, WP4): its tables (the list, and the first campaign's member sessions and addresses)
 * and its charts (the run's timeline and the campaign's source IPs over time), measured as the others.
 */
const CAMPAIGN_TABLES = [["Campaigns list", "campaigns_list", '.fp-table-wrap:has(> table[aria-label="Campaigns in this run"])'],
  ["Campaign sessions", "campaigns_sessions", '.fp-table-wrap:has(> table[aria-label^="Sessions of R"])'],
  ["Campaign addresses", "campaigns_addresses", '.fp-table-wrap:has(> table[aria-label^="Addresses of R"])']];
const CAMPAIGN_CHARTS = /^(Campaigns over time|Source IPs of R\d+ over time)/;
// Across days (WP5): the same parts, of the seeded history's campaigns (K ids)
const DAYS_TABLES = [["Campaigns across days", "campaigns_days_list", '.fp-table-wrap:has(> table[aria-label="Campaigns across days"])'],
  ["Campaign across days sessions", "campaigns_days_sessions", '.fp-table-wrap:has(> table[aria-label^="Sessions of K"])'],
  ["Campaign across days addresses", "campaigns_days_addresses", '.fp-table-wrap:has(> table[aria-label^="Addresses of K"])']];
const DAYS_CHARTS = /^(Campaigns over time|Source IPs of K\d+ over time)/;
const HISTORY_FIXTURE = path.join(__dirname, "..", "test", "fixtures", "history_30d.json");
const HISTORY_CAMPAIGNS = 40, HISTORY_REBUILT = "2026-11-16";

/** The seeded campaign history written into the page's storage (the database that holds its run); returns its name. */
const seedHistory = (page, history) => page.evaluate(async (h) => {
  const names = (await indexedDB.databases()).map((d) => d.name).filter((n) => n?.startsWith("fortiprint"));
  for (const name of names) {
    const db = await new Promise((res, rej) => { const q = indexedDB.open(name); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    if (!db.objectStoreNames.contains("kv")) { db.close(); continue; }
    const run = await new Promise((res, rej) => { const q = db.transaction("kv").objectStore("kv").get("value:run"); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    if (!run) { db.close(); continue; }
    await new Promise((res, rej) => { const tx = db.transaction("kv", "readwrite"); tx.objectStore("kv").put(h, "value:campaign_history"); tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
    db.close();
    return name;
  }
  return null;
}, history);

/** Chromium's number spin buttons: the width a number field gives up to them (the narrowest field that shows a value whole, less the value's width). */
const spinWidth = (page) => page.evaluate((fallback) => {
  const i = document.createElement("input");
  i.type = "number";
  i.value = "11111";
  Object.assign(i.style, { boxSizing: "content-box", padding: "0", border: "0", font: "13px monospace", position: "absolute", left: "-9999px" });
  document.body.appendChild(i);
  const c = document.createElement("canvas").getContext("2d");
  c.font = getComputedStyle(i).font;
  const text = c.measureText(i.value).width;
  const fits = (w) => { i.style.width = `${w}px`; return i.scrollWidth <= i.clientWidth; };
  let lo = Math.ceil(text), hi = Math.ceil(text) + 80;
  if (!fits(hi)) { i.remove(); return fallback; }
  while (lo < hi) { const m = (lo + hi) >> 1; if (fits(m)) hi = m; else lo = m + 1; }
  i.remove();
  return Math.max(0, Math.round(lo - text));
}, SPIN_FALLBACK);

/** Every Settings field: its placeholder and value against its inner width (text measured with the field's own font). */
const settingsFields = (page, spin) => page.evaluate(({ spin, arrow }) => {
  const c = document.createElement("canvas").getContext("2d");
  const widthOf = (el, text) => { const s = getComputedStyle(el); c.font = `${s.fontStyle} ${s.fontWeight} ${s.fontSize} ${s.fontFamily}`; return c.measureText(text).width; };
  return [...document.querySelectorAll(".fp-main input, .fp-main select, .fp-main textarea")].filter((el) => el.type !== "checkbox" && el.type !== "file" && el.offsetParent !== null).map((el) => {
    const s = getComputedStyle(el);
    const field = el.closest(".fp-field");
    const label = (field?.querySelector("label")?.innerText || field?.firstChild?.textContent || el.getAttribute("aria-label") || el.id || "").split("\n")[0].trim();
    // the field's box less its borders and padding (Chromium's clientWidth of a text field already leaves out the padding)
    const edges = ["borderLeftWidth", "borderRightWidth", "paddingLeft", "paddingRight"].reduce((m, k) => m + parseFloat(s[k]), 0);
    const kind = el.localName === "select" ? "select" : el.localName === "textarea" ? "textarea" : el.type;
    const inner = el.getBoundingClientRect().width - edges - (kind === "number" ? spin : 0) - (kind === "select" ? arrow : 0);
    const value = kind === "select" ? el.options[el.selectedIndex]?.text ?? "" : el.value;
    const longestLine = (t) => t.split("\n").reduce((m, l) => Math.max(m, widthOf(el, l)), 0);
    const ph = el.getAttribute("placeholder") || "";
    const r = { label, id: el.id || null, kind, width: Math.round(el.getBoundingClientRect().width), inner: Math.round(inner), placeholder: ph || null, value: kind === "textarea" ? null : value };
    if (ph) { r.placeholder_px = Math.round(longestLine(ph)); r.placeholder_cut = kind !== "textarea" && r.placeholder_px > inner; }
    if (kind !== "textarea" && value) { r.value_px = Math.round(widthOf(el, value)); r.value_cut = r.value_px > inner; }
    return r;
  });
}, { spin, arrow: ARROW });

/** The Network graph's always-shown labels (OUTLIER, CLUSTER, source IPs): their boxes, overlaps with each other, nodes and edges. */
const graphLabels = (page) => page.evaluate(() => {
  const s = window.__fpSigma;
  if (!s) return { present: false };
  const g = s.getGraph();
  const nodes = new Map(g.nodes().map((k) => {
    const d = s.getNodeDisplayData(k);
    const p = s.framedGraphToViewport(d);
    return [k, { k, d, x: p.x, y: p.y, r: s.scaleSize(d.size) }];
  }));
  const labels = [...nodes.values()].filter((n) => n.d.label && n.d.labelVisibility === "visible" && n.d.visibility !== "hidden").map((n) => {
    // the label's background: a labelBackground (drawn in the label's layer, after that layer's nodes) or a backdrop around
    // the label (drawn in the node's layer, before that layer's nodes); its box is the text's with the background's padding
    const backdrop = n.d.backdropVisibility === "visible" && n.d.backdropArea !== "node" && n.d.backdropColor && n.d.backdropColor !== "transparent";
    const pad = n.d.labelBackgroundColor ? null : backdrop ? Math.max(0, n.d.backdropLabelPadding >= 0 ? n.d.backdropLabelPadding : n.d.backdropPadding || 0) : 0;
    const b = s.labelRenderer.nodeLabelBox(pad === null ? n.d : { ...n.d, labelBackgroundColor: pad ? "#000" : null, labelBackgroundPadding: pad }, n.r);
    const tb = s.labelRenderer.nodeLabelBox({ ...n.d, labelBackgroundColor: null }, n.r); // the text alone
    return { node: n.k, text: n.d.label, position: n.d.labelPosition || "right", depth: n.d.labelDepth || null, node_depth: n.d.depth || null,
      background: n.d.labelBackgroundColor ? "labelBackground" : backdrop ? "backdrop" : null,
      box: { x: n.x + b.minX, y: n.y + b.minY, w: b.maxX - b.minX, h: b.maxY - b.minY }, text_box: { x: n.x + tb.minX, y: n.y + tb.minY, w: tb.maxX - tb.minX, h: tb.maxY - tb.minY } };
  });
  const inter = (a, b) => Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)) * Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y));
  const pairs = [];
  for (let i = 0; i < labels.length; i++) for (let j = i + 1; j < labels.length; j++) {
    const a = inter(labels[i].box, labels[j].box);
    if (a > 1) pairs.push({ a: labels[i].text, b: labels[j].text, area_px2: Math.round(a) });
  }
  const discHits = (b, n) => { const cx = Math.max(b.x, Math.min(n.x, b.x + b.w)), cy = Math.max(b.y, Math.min(n.y, b.y + b.h)); return Math.hypot(n.x - cx, n.y - cy) < n.r; };
  const segHits = (b, x1, y1, x2, y2) => {
    // Liang-Barsky clipping of the segment to the box
    let t0 = 0, t1 = 1;
    const dx = x2 - x1, dy = y2 - y1;
    for (const [p, q] of [[-dx, x1 - b.x], [dx, b.x + b.w - x1], [-dy, y1 - b.y], [dy, b.y + b.h - y1]]) {
      if (p === 0) { if (q < 0) return false; continue; }
      const t = q / p;
      if (p < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; }
    }
    return t1 - t0 > 1e-9;
  };
  const edges = g.edges().map((e) => [nodes.get(g.source(e)), nodes.get(g.target(e))]);
  // sigma.js draws its layers in order (depthLayers); in a layer, backdrops, then the nodes, then label backgrounds, then
  // labels' text. A labelBackground hides a node under it whose layer is not after the label's; a backdrop one whose layer is
  // before its node's. A node whose layer is after the label's is drawn over the label's text.
  const layers = s.depthLayers || ["edges", "topEdges", "nodes", "topNodes"];
  const layer = (d) => layers.indexOf(d || "nodes");
  for (const l of labels) {
    const others = [...nodes.values()].filter((n) => n.k !== l.node);
    const covered = others.filter((n) => discHits(l.box, n));
    l.nodes_covered = covered.length;
    l.nodes_hidden = l.background === "labelBackground" ? covered.filter((n) => layer(n.d.depth) <= layer(l.depth)).length
      : l.background === "backdrop" ? covered.filter((n) => layer(n.d.depth) < layer(l.node_depth)).length : 0;
    l.nodes_over_text = others.filter((n) => layer(n.d.depth) > layer(l.depth) && discHits(l.text_box, n)).map((n) => n.d.label || n.k);
    l.edges_crossing = edges.filter(([a, b]) => segHits(l.box, a.x, a.y, b.x, b.y)).length;
  }
  const dims = s.getDimensions();
  return { present: true, viewport: dims, nodes: nodes.size, edges: edges.length, labels: labels.length, overlapping_pairs: pairs, nodes_covered: labels.reduce((m, l) => m + l.nodes_covered, 0),
    nodes_hidden: labels.reduce((m, l) => m + l.nodes_hidden, 0), text_under_nodes: labels.filter((l) => l.nodes_over_text.length).map((l) => l.text),
    edges_crossing: labels.reduce((m, l) => m + l.edges_crossing, 0), with_background: labels.filter((l) => l.background).length,
    outside_view: labels.filter((l) => l.box.x < 0 || l.box.y < 0 || l.box.x + l.box.w > dims.width || l.box.y + l.box.h > dims.height).map((l) => l.text), detail: labels };
});

// ---- pass rules ----
function judge(m) {
  const f = [];
  for (const h of m.histograms || []) {
    if (h.invisible_nonempty.length) f.push(`${h.label}: ${h.invisible_nonempty.length} bin(s) holding sessions drawn under ${MIN_BAR} px (${h.invisible_nonempty.map((b) => `${b.lo}-${b.hi}: ${b.count} session(s), ${b.drawn_px} px`).join("; ")})`);
    if (h.drawn_empty.length) f.push(`${h.label}: ${h.drawn_empty.length} empty bin(s) drawn`);
    if (h.bad_tooltips.length) f.push(`${h.label}: tooltip not the real count (${h.bad_tooltips.map((b) => `${b.count} -> ${JSON.stringify(b.tooltip)}`).join("; ")})`);
  }
  if (m.histograms_expected && (m.histograms || []).length < m.histograms_expected) f.push(`only ${(m.histograms || []).length} of ${m.histograms_expected} histograms shown`);
  // every table measured, by the same rules (the Anomalies table's as in 0.4.1, and it needs its session open)
  const tables = [["Anomalies table", m.table, true], ...(m.tables || []).map((x) => [x.name, x.table, !!x.panel])];
  for (const [name, t, panel] of tables) {
    if (!t) continue;
    if (!t.present) { f.push(`no ${name}`); continue; }
    if (m.width >= 1600 && t.overflows) f.push(`${name} at ${m.width} px: ${t.scrollWidth} px wide in a ${t.clientWidth} px box; out of view: ${t.out_of_view.join(", ")}`);
    if (t.cut_cells.length) f.push(`${name} at ${m.width} px: ${t.cut_cells.length} cell(s) cut (${t.cut_cells.slice(0, 4).map((c) => c.column).join(", ")})`);
    if (t.heads.some((h) => h.cut)) f.push(`${name} at ${m.width} px: header(s) cut`);
    if (t.overflows && !t.hint?.shown) f.push(`${name} at ${m.width} px scrolls sideways (${t.scrollWidth} in ${t.clientWidth} px) and nothing says so`);
    if (!t.overflows && t.hint?.shown) f.push(`${name} at ${m.width} px fits, yet the scroll hint is shown`);
    if (panel && !t.panel?.title) f.push(name === "Anomalies table" ? `Anomalies at ${m.width} px: no session open` : `${name} at ${m.width} px: no panel open beside it`);
  }
  // Threat IPs (0.5.0): the nine tiles, and the source IP's panel
  const tt = m.threat_tiles;
  if (tt) {
    if (!tt.present) f.push("no Threat IPs tiles");
    else {
      if (tt.tiles !== 9) f.push(`Threat IPs at ${m.width} px: ${tt.tiles} tiles, not 9`);
      if (tt.overflows || tt.detail.some((t) => !t.inside)) f.push(`Threat IPs at ${m.width} px: tiles out of their row (${tt.detail.filter((t) => !t.inside).map((t) => t.label).join(", ") || "it scrolls"})`);
      for (const t of tt.detail) if (t.cut.length) f.push(`Threat IPs at ${m.width} px: tile "${t.label}" cuts its text (${t.cut.join("; ")})`);
    }
  }
  // Threat IPs' External scope (WP3c): every inbound column drawn, a value in each row, external rows only, the panel's line
  const ex = m.external;
  if (ex) {
    const at = `Threat IPs External at ${m.width} px`;
    if (!ex.present) f.push(`${at}: no source table`);
    else {
      if (ex.pressed !== "External") f.push(`${at}: the scope pressed is ${ex.pressed}, not External`);
      if (!ex.rows) f.push(`${at}: no rows`);
      for (const c of ex.columns) {
        if (!c.found) f.push(`${at}: no column "${c.name}" (headers: ${ex.heads.join(", ")})`);
        else {
          if (!(c.width > 0)) f.push(`${at}: column "${c.name}" is not drawn`);
          if (c.empty_rows.length) f.push(`${at}: column "${c.name}" is empty in ${c.empty_rows.length} row(s) (${c.empty_rows.slice(0, 3).join(", ")})`);
        }
      }
      if (ex.not_external.length) f.push(`${at}: ${ex.not_external.length} row(s) without the external tag (${ex.not_external.slice(0, 3).join(", ")})`);
      const tall = (ex.row_lines || []).filter((r) => r.lines > MAX_ROW_LINES);
      if (tall.length) f.push(`${at}: ${tall.length} row(s) more than ${MAX_ROW_LINES} lines tall (${tall.slice(0, 3).map((r) => `${r.key} ${r.lines} lines, ${r.height} px, in ${r.tallest}`).join("; ")})`);
      if (!ex.panel?.title) f.push(`${at}: no source IP panel open`);
      else if (!ex.panel.inbound) f.push(`${at}: the panel of ${ex.panel.title} has no Inbound line`);
    }
  }
  // threat intel (WP8): tile 7 with a count, the whole load covered, the Intel column drawn with a value in every row and a
  // listed badge, the contact-only row with its listing
  const it = m.intel;
  if (it) {
    const at = `Threat IPs (threat intel) at ${m.width} px`;
    if (!it.tile) f.push(`${at}: no Threat intel tile`);
    else if (!/^\d[\d,]*$/.test(it.tile.value || "")) f.push(`${at}: the Threat intel tile shows ${JSON.stringify(it.tile.value)}, not a count`);
    else if (!/whole load$/.test(it.tile.note || "")) f.push(`${at}: the Threat intel tile's note is ${JSON.stringify(it.tile.note)}`);
    if (!/^Threat intel: .* matched against all traffic of the loaded range/.test(it.coverage || "")) f.push(`${at}: the coverage line is ${JSON.stringify(it.coverage)}`);
    if (!it.present) f.push(`${at}: no source table`);
    else {
      if (it.intel_at < 0) f.push(`${at}: no Intel column (headers: ${it.heads.join(", ")})`);
      else {
        if (!(it.intel_width > 0)) f.push(`${at}: the Intel column is not drawn`);
        if (it.empty_rows.length) f.push(`${at}: the Intel column is empty in ${it.empty_rows.length} row(s) (${it.empty_rows.slice(0, 3).join(", ")})`);
        if (!it.listed_rows.length) f.push(`${at}: no row with a listed badge`);
      }
      if (!it.contact_only) f.push(`${at}: no contact-only row`);
      else if (it.contact_only.first !== "no analysed session" || !(it.contact_only.intel || "").includes("203.0.113.77")) f.push(`${at}: the contact-only row reads ${JSON.stringify(it.contact_only)}`);
    }
  }
  const ig = m.intel_graph;
  if (ig) {
    const at = `Network graph (threat intel) at ${m.width} px`;
    if (!ig.listed.length) f.push(`${at}: no listed node`);
    else if (!ig.rings || !(ig.ring_px > 0)) f.push(`${at}: ${ig.listed.length} listed node(s) and no ring drawn`);
    if (ig.listed.length && !ig.legend) f.push(`${at}: the legend has no "listed by threat intel" key`);
  }
  // the screenshot of a Threat IPs panel begins at its heading and buttons (WP3c-R4): measured just before the screenshot
  const ph = m.threat_panel_top;
  if (ph?.present && !ph.in_view) f.push(`Threat IPs${m.step === "external" ? " External" : ""} at ${m.width} px: the panel of ${ph.title} is scrolled ${ph.scroll_top} px past its heading in the screenshot`);
  const tp = m.threat_panel;
  if (tp) {
    if (!tp.present) f.push(`Threat IPs at ${m.width} px: no source IP panel`);
    else if (tp.overflows || tp.wider_than_panel.length) f.push(`Threat IPs at ${m.width} px: the panel of ${tp.title} holds something wider than it (${tp.wider_than_panel.slice(0, 3).join("; ") || "it scrolls sideways"})`);
  }
  // the Threat IPs charts: the two activity charts and the panel's (WP3b fix round)
  if (m.threat_charts) {
    if (m.threat_charts.length < 3) f.push(`Threat IPs at ${m.width} px: ${m.threat_charts.length} of 3 charts shown (${m.threat_charts.map((c) => c.label).join(", ")})`);
    for (const c of m.threat_charts) {
      if (c.cut.length) f.push(`Threat IPs at ${m.width} px: "${c.label}" (${c.width} px) cuts text at its edge: ${c.cut.slice(0, 3).join("; ")}`);
      if (c.overlaps.length) f.push(`Threat IPs at ${m.width} px: "${c.label}" draws texts over each other: ${c.overlaps.slice(0, 3).join("; ")}`);
    }
  }
  // Campaigns, This run (WP4): the list's nine columns, a campaign's detail open, both timelines with every text inside
  const cp = m.campaigns;
  if (cp) {
    const at = `Campaigns (This run) at ${m.width} px`;
    if (!cp.rows) f.push(`${at}: no campaign listed`);
    if (cp.columns.length !== 9) f.push(`${at}: ${cp.columns.length} columns, not 9 (${cp.columns.join(", ")})`);
    if (!cp.detail) f.push(`${at}: the detail of ${cp.pick} is not shown`);
    if ((m.campaign_charts || []).length < 2) f.push(`${at}: ${(m.campaign_charts || []).length} of 2 timelines shown`);
    for (const c of m.campaign_charts || []) {
      if (c.cut.length) f.push(`${at}: "${c.label}" (${c.width} px) cuts text at its edge: ${c.cut.slice(0, 3).join("; ")}`);
      if (c.overlaps.length) f.push(`${at}: "${c.label}" draws texts over each other: ${c.overlaps.slice(0, 3).join("; ")}`);
    }
  }
  // Campaigns, Across days (WP5): the seeded history's 40 campaigns, nine columns, the detail, the rebuild marked, both timelines
  const cd = m.campaigns_days;
  if (cd) {
    const at = `Campaigns (Across days) at ${m.width} px`;
    if (cd.rows !== HISTORY_CAMPAIGNS) f.push(`${at}: ${cd.rows} campaigns listed, not the seeded history's ${HISTORY_CAMPAIGNS}`);
    if (cd.columns.length !== 9) f.push(`${at}: ${cd.columns.length} columns, not 9 (${cd.columns.join(", ")})`);
    if (!cd.detail) f.push(`${at}: the detail of ${cd.pick} is not shown`);
    if (cd.days !== 30) f.push(`${at}: the timeline has ${cd.days} days, not 30`);
    if (!cd.rebuilt) f.push(`${at}: the timeline does not mark the baseline rebuild of ${HISTORY_REBUILT}`);
    if ((m.campaign_days_charts || []).length < 2) f.push(`${at}: ${(m.campaign_days_charts || []).length} of 2 timelines shown`);
    for (const c of m.campaign_days_charts || []) {
      if (c.cut.length) f.push(`${at}: "${c.label}" (${c.width} px) cuts text at its edge: ${c.cut.slice(0, 3).join("; ")}`);
      if (c.overlaps.length) f.push(`${at}: "${c.label}" draws texts over each other: ${c.overlaps.slice(0, 3).join("; ")}`);
    }
  }
  for (const s of m.settings || []) {
    if (s.placeholder_cut) f.push(`Settings at ${m.width} px (${s.source}): placeholder "${s.placeholder}" of "${s.label}" is cut (${s.placeholder_px} px of text in ${s.inner} px)`);
    if (s.value_cut) f.push(`Settings at ${m.width} px (${s.source}): value "${s.value}" of "${s.label}" is cut (${s.value_px} px of text in ${s.inner} px)`);
  }
  const tl = m.timeline;
  if (tl) {
    if (!tl.present) f.push("no Sessions over time chart");
    else {
      for (const l of tl.labels) if (l.marks_covered) f.push(`Sessions over time: label "${l.text}" covers ${l.marks_covered} session mark(s)`);
      if (m.thresholdKey && !tl.labels.some((l) => l.text.includes(m.thresholdKey)) && !tl.keys.some((k) => k.shown && k.text.includes(m.thresholdKey))) f.push(`Sessions over time: no key or label shown names "${m.thresholdKey}"`);
    }
  }
  for (const [g, scope, overlapsJudged] of [[m.graph, "Anomalous source IPs", true], [m.graph_all, "All source IPs", false]]) {
    if (!g) continue;
    const at = `Network graph (${scope})`;
    if (!g.present) { f.push(`${at}: no graph renderer`); continue; }
    if (overlapsJudged && g.overlapping_pairs.length) f.push(`${at}: ${g.overlapping_pairs.length} pair(s) of always-shown labels overlap (${g.overlapping_pairs.slice(0, 3).map((p) => `${p.a} / ${p.b}`).join("; ")})`);
    if (g.nodes_hidden) f.push(`${at}: always-shown labels hide ${g.nodes_hidden} node(s) under their background (${g.detail.filter((l) => l.nodes_hidden).map((l) => l.text).slice(0, 4).join("; ")})`);
    if (g.text_under_nodes.length) f.push(`${at}: nodes are drawn over the text of ${g.text_under_nodes.length} label(s) (${g.text_under_nodes.slice(0, 4).join("; ")})`);
    if (g.with_background < g.labels) f.push(`${at}: ${g.labels - g.with_background} of ${g.labels} always-shown labels have no background (edges run through their text)`);
    if (g.outside_view.length) f.push(`${at}: label(s) cut at the graph's edge (${g.outside_view.slice(0, 3).join("; ")})`);
  }
  return f;
}

// ---- the local run ----
function demoSessions() {
  const logs = process.env.FORTIPRINT_DEMO || path.join(os.tmpdir(), "fortiprint-demo-seed7");
  const repo = path.resolve(__dirname, "..", "..");
  const out = path.join(logs, "sessions");
  const files = { baseline: path.join(out, "baseline.json"), live: path.join(out, "live.json") };
  if (fs.existsSync(files.live)) return files;
  fs.mkdirSync(logs, { recursive: true });
  if (!fs.existsSync(path.join(logs, "live.log"))) {
    // as test/_demo.mjs: written in a folder of its own, then moved in
    const tmp = fs.mkdtempSync(path.join(logs, ".synth-"));
    try {
      execFileSync("python3", ["-m", "fortiprint", "synth", "--out", tmp], { cwd: repo, stdio: "ignore" });
      for (const f of ["baseline.log", "live.log"]) fs.renameSync(path.join(tmp, f), path.join(logs, f));
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  }
  fs.mkdirSync(out, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(out, ".export-"));
  try {
    for (const k of ["baseline", "live"]) execFileSync("python3", ["-m", "fortiprint", "export", path.join(logs, `${k}.log`), "--out", path.join(tmp, `${k}.json`)], { cwd: repo, stdio: "ignore" });
    for (const k of ["baseline", "live"]) fs.renameSync(path.join(tmp, `${k}.json`), files[k]); // live last: it marks the folder whole
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  return files;
}

/** The demo logs with the opt-in inbound scenario (fortiprint synth --inbound), exported with Sources "all". */
function inboundSessions() {
  const logs = process.env.FORTIPRINT_DEMO_INBOUND || path.join(os.tmpdir(), "fortiprint-demo-seed7-inbound");
  const repo = path.resolve(__dirname, "..", "..");
  const out = path.join(logs, "sessions-all");
  const files = { baseline: path.join(out, "baseline.json"), live: path.join(out, "live.json") };
  if (fs.existsSync(files.live)) return files;
  fs.mkdirSync(logs, { recursive: true });
  if (!fs.existsSync(path.join(logs, "truth.json"))) {
    // as test/inbound.test.mjs: written in a folder of its own, then moved in (truth.json last: it marks the folder whole)
    const tmp = fs.mkdtempSync(path.join(logs, ".synth-"));
    try {
      execFileSync("python3", ["-m", "fortiprint", "synth", "--inbound", "--out", tmp], { cwd: repo, stdio: "ignore" });
      for (const f of ["baseline.log", "live.log", "truth.json"]) fs.renameSync(path.join(tmp, f), path.join(logs, f));
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  }
  fs.mkdirSync(out, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(out, ".export-"));
  try {
    for (const k of ["baseline", "live"]) execFileSync("python3", ["-m", "fortiprint", "export", path.join(logs, `${k}.log`), "--sources", "all", "--out", path.join(tmp, `${k}.json`)], { cwd: repo, stdio: "ignore" });
    for (const k of ["baseline", "live"]) fs.renameSync(path.join(tmp, `${k}.json`), files[k]); // live last: it marks the folder whole
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  return files;
}

const INDEX = '<!doctype html><html><head><meta charset="utf-8"><title>FortiPrint layout check</title></head><body>'
  + '<script src="/pages/fortiprint.js"></script></body></html>';
const TYPES = { ".js": "text/javascript", ".mjs": "text/javascript" };
function serve(dir) {
  const bundle = patchBundle(fs.readFileSync(path.join(dir, "fortiprint.js"), "utf8"));
  const server = http.createServer((req, res) => {
    const u = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (u === "/") { res.writeHead(200, { "content-type": "text/html; charset=utf-8" }); res.end(INDEX); return; }
    if (u === "/pages/fortiprint.js") { res.writeHead(200, { "content-type": "text/javascript" }); res.end(bundle); return; }
    const file = path.join(dir, u.replace(/^\/pages\//, ""));
    if (!u.startsWith("/pages/") || !file.startsWith(dir + path.sep)) { res.writeHead(404); res.end(); return; }
    fs.readFile(file, (e, b) => {
      if (e) { res.writeHead(404); res.end(); return; }
      res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
      res.end(b);
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

const tab = async (page, name) => {
  await page.click(`.fp-tab:has-text("${name}")`);
  await page.waitForFunction((n) => document.querySelector(".fp-tab[aria-selected=true]")?.textContent.startsWith(n), name, { timeout: 30000 });
  await page.evaluate(() => window.scrollTo(0, 0));
};
/** Waits for a new toast (one not seen by an earlier wait) whose text matches, with no operation running; then marks every toast seen. */
async function toastThen(page, re, timeout = 300000) {
  const fresh = (src) => [...document.querySelectorAll(".fp-toast:not([data-lc-seen])")].find((t) => new RegExp(src).test(t.innerText));
  await page.waitForFunction(`(${fresh})(${JSON.stringify(re.source)}) && !document.querySelector(".fp-progress")`, null, { timeout, polling: 250 });
  return page.evaluate(`(() => { const t = (${fresh})(${JSON.stringify(re.source)}).innerText.trim(); document.querySelectorAll(".fp-toast").forEach((x) => x.setAttribute("data-lc-seen", "")); return t; })()`);
}
/** Waits until nothing moves: no operation, no toast-free busy text, the layout the same for three polls. */
async function settle(page, need, timeout = 60000) {
  const t0 = Date.now();
  let last = null, stable = 0;
  while (Date.now() - t0 < timeout) {
    const k = await page.evaluate((need) => {
      if (document.querySelector(".fp-progress")) return null;
      if (/Loading…|Laying out…|Projecting…|Waiting for/.test(document.querySelector(".fp-main")?.innerText || "")) return null;
      if (need && !document.querySelector(need)) return null;
      return `${document.documentElement.scrollHeight}|${[...document.querySelectorAll("canvas")].map((c) => `${c.width}x${c.height}`).join(",")}|${document.querySelector(".fp-main").innerText.length}`;
    }, need || null);
    stable = k && k === last ? stable + 1 : 0;
    last = k;
    if (stable >= 3) return true;
    await page.waitForTimeout(400);
  }
  return false;
}

/** Demo data into the page: baseline sessions, Build, Auto-tune, Apply, live sessions, Analyse. */
async function prepare(page, files) {
  const steps = {};
  await page.evaluate(() => document.querySelectorAll(".fp-toast").forEach((x) => x.setAttribute("data-lc-seen", "")));
  await tab(page, "Data & baseline");
  const inputs = page.locator('.fp-main input[type="file"]');
  await inputs.nth(0).setInputFiles(files.baseline);
  steps.baseline = await toastThen(page, /Loaded [\d,]+ sessions/);
  await page.click('.fp-main button:has-text("Build baseline")');
  steps.build = await toastThen(page, /Baseline built/);
  await page.click('.fp-main button:has-text("Auto-tune from baseline")');
  await page.waitForSelector('.fp-main button.sm:text-is("Apply")', { timeout: 300000 });
  await page.waitForFunction(() => !document.querySelector(".fp-progress"), null, { timeout: 300000 });
  await page.click('.fp-main button.sm:text-is("Apply")');
  steps.apply = await toastThen(page, /Thresholds applied/);
  await inputs.nth(1).setInputFiles(files.live);
  steps.live = await toastThen(page, /Loaded [\d,]+ sessions/);
  await page.click('.fp-main button.primary:has-text("Analyse")');
  steps.analyse = await toastThen(page, /anomalies in [\d,]+ sessions/);
  return steps;
}

// the typed list of the WP8 acceptance (as test/host.test.mjs) and the planted lines: 10.10.1.16 has no live session
const INTEL_TYPED = "45.77.12.9, feed-a\n185.220.101.47, feed-b\n203.0.113.77, feed-c";
const CONTACT_ONLY = "10.10.1.16";
function plantedLog(dir) {
  const t0 = 1796860800 + 12 * 3600; // 2026-12-10 12:00 UTC, in the demo's live day
  const text = [0, 1, 2].map((i) => `date=2026-12-10 time=12:0${i}:00 eventtime=${t0 + 60 * i}000000000 tz="+0000" logid="0000000013" type="traffic" `
    + `subtype="forward" srcip=${CONTACT_ONLY} srcport=51000 dstip=203.0.113.77 dstport=443 proto=6 action="close" duration=2 sentbyte=1200 rcvdbyte=5400\n`).join("");
  const file = path.join(dir, "planted.log");
  fs.writeFileSync(file, text);
  return file;
}

/**
 * The raw-log variant (WP8): baseline sessions and Build, the typed list entered in Settings and saved, then the raw live log
 * and the planted lines in one load, and Analyse (no auto-tune: the thresholds play no part in what is measured).
 */
async function prepareRaw(page, files, raw) {
  const steps = {};
  await page.evaluate(() => document.querySelectorAll(".fp-toast").forEach((x) => x.setAttribute("data-lc-seen", "")));
  await tab(page, "Data & baseline");
  const inputs = page.locator('.fp-main input[type="file"]');
  await inputs.nth(0).setInputFiles(files.baseline);
  steps.baseline = await toastThen(page, /Loaded [\d,]+ sessions/);
  await page.click('.fp-main button:has-text("Build baseline")');
  steps.build = await toastThen(page, /Baseline built/);
  await tab(page, "Settings");
  await page.waitForSelector("#fp-set-intel_list", { timeout: 60000 });
  await page.fill("#fp-set-intel_list", INTEL_TYPED);
  await page.click('.fp-main button:has-text("Save settings")');
  steps.settings = await toastThen(page, /Settings saved/);
  await tab(page, "Data & baseline");
  await page.locator('.fp-main input[type="file"]').nth(1).setInputFiles(raw);
  steps.live = await toastThen(page, /Loaded [\d,]+ sessions/);
  await page.click('.fp-main button.primary:has-text("Analyse")');
  steps.analyse = await toastThen(page, /anomalies in [\d,]+ sessions/);
  return steps;
}

/**
 * Threat intel on Threat IPs (WP8): tile 7's value and note, the coverage line, the source table's Intel column (a value in
 * every row, the listed badges), the contact-only row (its first cell, its Intel cell).
 */
const intelCells = (page, contactOnly) => page.evaluate(({ table, contactOnly }) => {
  const wrap = document.querySelector(table);
  const tile = [...document.querySelectorAll(".fp-threat-tiles > .fp-tile")].find((t) => t.querySelector(":scope > .label")?.innerText.trim() === "Threat intel");
  const out = { tile: tile ? { value: tile.querySelector(":scope > .value")?.innerText.trim() ?? null, note: tile.querySelector(":scope > .note")?.innerText.trim() ?? null } : null,
    coverage: document.querySelector("[data-intel-coverage]")?.innerText.trim() || null };
  if (!wrap) return { ...out, present: false };
  const heads = [...wrap.querySelectorAll("thead th")].map((th) => th.innerText.replace(/[\u25b2\u25bc?]/g, "").trim());
  const at = heads.indexOf("Intel");
  const rows = [...wrap.querySelectorAll("tbody tr[data-row-key]")];
  const cell = (tr) => tr.children[at];
  const one = rows.find((tr) => tr.getAttribute("data-row-key") === contactOnly);
  return { ...out, present: true, heads, intel_at: at, rows: rows.length,
    intel_width: at < 0 ? 0 : Math.round(wrap.querySelector(`thead th:nth-child(${at + 1})`).getBoundingClientRect().width),
    empty_rows: at < 0 ? [] : rows.filter((tr) => !cell(tr)?.innerText.trim()).map((tr) => tr.getAttribute("data-row-key")),
    listed_rows: at < 0 ? [] : rows.filter((tr) => cell(tr)?.querySelector('[role="img"][aria-label^="listed by threat intel"]')).map((tr) => tr.getAttribute("data-row-key")),
    contact_only: one ? { first: one.children[0]?.innerText.trim(), intel: at < 0 ? null : cell(one)?.innerText.trim() } : null };
}, { table: SOURCE_TABLE, contactOnly });

/** One window width of the threat-intel step (WP8), on the page prepared with prepareRaw. */
async function measureIntel(page, width, { shots = null, tag = "" } = {}) {
  const m = { width, step: "intel", theme: await page.evaluate(() => document.querySelector(".fp-root").getAttribute("data-theme")) };
  await tab(page, "Threat IPs");
  await page.waitForSelector(".fp-threat-tiles .fp-tile", { timeout: 60000 });
  await page.selectOption('.fp-main select[aria-label="Show"]', "all");
  await page.waitForFunction((ip) => document.querySelector('.fp-threat-tiles button.fp-tile[aria-pressed="true"] .label')?.textContent === "Source IPs"
    && !!document.querySelector(`table[aria-label="Source IPs"] tbody tr[data-row-key="${ip}"]`), CONTACT_ONLY, { timeout: 60000 });
  await settle(page);
  await page.locator(`table[aria-label="Source IPs"] tbody tr[data-row-key="${CONTACT_ONLY}"]`).click();
  await page.waitForFunction((ip) => document.querySelector("[data-split-panel] h2")?.textContent === ip, CONTACT_ONLY, { timeout: 60000 });
  await panelToTop(page);
  await settle(page);
  m.intel = await intelCells(page, CONTACT_ONLY);
  m.threat_tiles = await threatTiles(page);
  m.threat_panel = await panelBox(page, "[data-split-panel]");
  m.tables = [{ name: "Threat IPs source table (threat intel)", key: "threats_sources_intel", panel: true, table: await tableAt(page, SOURCE_TABLE, { panel: "[data-split-panel]" }) }];
  m.threat_panel_top = await panelHeading(page);
  if (shots) {
    fs.mkdirSync(shots, { recursive: true });
    await page.mouse.move(1, 1);
    await page.waitForFunction(() => !document.querySelector(".fp-toast"), null, { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(shots, `${tag}threats-intel.png`), fullPage: true });
  }
  // the Network graph (spec 2.9): the listed peers' nodes, their ring drawn over the graph, the legend's key
  await tab(page, "Network graph");
  await page.waitForFunction(() => !!window.__fpSigma && !!document.querySelector(".fp-graph canvas")
    && /source IPs · [\d,]+ sessions/.test(document.querySelector(".fp-main").innerText) && !/Laying out/.test(document.querySelector(".fp-main").innerText), null, { timeout: 120000 });
  await settle(page, ".fp-graph canvas");
  await page.waitForTimeout(800);
  m.intel_graph = await page.evaluate(() => {
    const g = window.__fpSigma.getGraph();
    const listed = g.filterNodes((k, a) => a.data?.listed).map((k) => g.getNodeAttribute(k, "data").ip || k);
    const rings = document.querySelector(".fp-graph-rings");
    let px = 0;
    if (rings && rings.width && rings.height) {
      const d = rings.getContext("2d").getImageData(0, 0, rings.width, rings.height).data;
      for (let i = 3; i < d.length; i += 4) if (d[i] > 0) px++;
    }
    const legend = [...document.querySelectorAll(".fp-main .k")].some((el) => el.textContent.trim() === "listed by threat intel");
    return { listed, rings: !!rings, ring_px: px, legend };
  });
  if (shots) {
    await page.mouse.move(1, 1);
    await page.waitForTimeout(300);
    await page.screenshot({ path: path.join(shots, `${tag}graph-intel.png`) });
  }
  m.failures = judge(m);
  m.pass = !m.failures.length;
  return m;
}

/** One window width: every measurement, with the theme as it is. */
async function measureAll(page, width, { shots = null, tag = "", seeded = false } = {}) {
  const m = { width, theme: await page.evaluate(() => document.querySelector(".fp-root").getAttribute("data-theme")) };
  const truth = await stored(page);
  m.thresholdKey = truth.run?.thresholds ? `OUTLIER threshold ${truth.run.thresholds.outlier}` : null;
  // a screenshot for a person: no pointer over the page, no tooltip left from the measurements, no toast (they last seconds)
  const shot = async (name, opts = {}) => {
    if (!shots) return;
    fs.mkdirSync(shots, { recursive: true });
    await page.mouse.move(1, 1);
    await page.evaluate(() => (window.__fpCharts || []).forEach((c) => { if (!c.isDisposed()) c.dispatchAction({ type: "hideTip" }); }));
    await page.waitForFunction(() => !document.querySelector(".fp-toast"), null, { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(shots, `${tag}${name}.png`), ...opts });
  };
  await tab(page, "Overview");
  await settle(page, ".fp-main canvas");
  m.histograms = await histograms(page, truth);
  m.timeline = await timeline(page);
  await shot("overview");
  await tab(page, "Vector DB");
  await settle(page, ".fp-main canvas");
  m.histograms.push(...await histograms(page, truth));
  m.histograms_expected = HIST.length;
  await shot("vdb", { fullPage: true });
  await tab(page, "Anomalies");
  await page.click('.fp-seg button:has-text("Anomalies")').catch(() => {});
  await page.locator(".fp-grid.split > .fp-card:first-child .fp-table tbody tr").first().click();
  await page.waitForFunction(() => /@/.test(document.querySelector(".fp-grid.split > .fp-card:nth-child(2) h2")?.textContent || ""), null, { timeout: 60000 });
  await settle(page);
  m.table = await anomaliesTable(page);
  await shot("anomalies");
  // Patterns (0.5.0): the library, then the drill-down of the pattern with the most sessions (flagged and not flagged)
  await tab(page, "Patterns");
  await page.waitForSelector('table[aria-label="Pattern library"] tbody tr', { timeout: 60000 });
  await settle(page);
  m.tables = [{ name: PATTERN_TABLES[0][0], key: PATTERN_TABLES[0][1], table: await tableAt(page, PATTERN_TABLES[0][2]) }];
  const pick = await page.evaluate(() => {
    const rows = [...document.querySelectorAll('table[aria-label="Pattern library"] tbody tr')];
    const n = (td) => Number((td?.innerText || "").replace(/[^\d,].*$/s, "").replace(/,/g, "")) || 0;
    const sizes = rows.map((tr) => n(tr.children[3]) + n(tr.children[4]));
    const i = sizes.indexOf(Math.max(...sizes));
    return { index: i, sessions: sizes[i] ?? 0, name: rows[i]?.children[0]?.innerText.trim() || null };
  });
  m.patterns_pick = pick;
  if (pick.index >= 0) {
    await page.locator('table[aria-label="Pattern library"] tbody tr').nth(pick.index).click();
    await page.waitForSelector('table[aria-label^="Sessions with"]', { timeout: 60000 });
    await page.waitForFunction(() => /Sessions [\d,]+-[\d,]+ of|No session with this pattern/.test(document.querySelector(".fp-main")?.innerText || ""), null, { timeout: 60000 });
    await settle(page);
    m.tables.push({ name: PATTERN_TABLES[1][0], key: PATTERN_TABLES[1][1], table: await tableAt(page, PATTERN_TABLES[1][2]) });
  }
  await shot("patterns", { fullPage: true });
  // Campaigns, This run (0.5.0, WP4): the list, the timeline, then the first campaign's detail (its lanes and tables); the
  // tab opens Across days while the campaign history is kept (WP5): This run is chosen first
  await tab(page, "Campaigns");
  await page.waitForSelector('.fp-main .fp-seg button:text-is("This run")', { timeout: 60000 });
  await page.click('.fp-main .fp-seg button:text-is("This run")');
  await page.waitForSelector('table[aria-label="Campaigns in this run"] tbody tr[data-row-key]', { timeout: 60000 });
  await settle(page, ".fp-main canvas");
  const firstCampaign = page.locator('table[aria-label="Campaigns in this run"] tbody tr[data-row-key]').first();
  const cid = await firstCampaign.getAttribute("data-row-key");
  await firstCampaign.click();
  await page.waitForFunction((id) => [...document.querySelectorAll(".fp-main h2")].some((h) => h.textContent === `Campaign ${id}`)
    && !!document.querySelector(`table[aria-label="Sessions of ${id}"]`), cid, { timeout: 60000 });
  await settle(page, ".fp-main canvas");
  m.campaigns = await page.evaluate((id) => ({ pick: id, rows: document.querySelectorAll('table[aria-label="Campaigns in this run"] tbody tr[data-row-key]').length,
    columns: [...document.querySelectorAll('table[aria-label="Campaigns in this run"] thead th')].map((th) => th.innerText.replace(/[▲▼]/g, "").trim()),
    detail: [...document.querySelectorAll(".fp-main h2")].some((h) => h.textContent === `Campaign ${id}`) }), cid);
  for (const [name, key, selector] of CAMPAIGN_TABLES) m.tables.push({ name, key, table: await tableAt(page, selector) });
  m.campaign_charts = await chartTexts(page, CAMPAIGN_CHARTS);
  await shot("campaigns", { fullPage: true });
  // Campaigns, Across days (0.5.0, WP5): the seeded 30-day history (seedHistory): the list, the timeline, the first detail
  if (seeded) {
    await page.click('.fp-main .fp-seg button:text-is("Across days")');
    await page.waitForSelector('table[aria-label="Campaigns across days"] tbody tr[data-row-key]', { timeout: 60000 });
    await settle(page, ".fp-main canvas");
    const firstDays = page.locator('table[aria-label="Campaigns across days"] tbody tr[data-row-key]').first();
    const kid = await firstDays.getAttribute("data-row-key");
    await firstDays.click();
    await page.waitForFunction((id) => [...document.querySelectorAll(".fp-main h2")].some((h) => h.textContent === `Campaign ${id}`)
      && !!document.querySelector(`table[aria-label="Sessions of ${id}"]`), kid, { timeout: 60000 });
    await settle(page, ".fp-main canvas");
    m.campaigns_days = await page.evaluate(({ id, rebuilt }) => {
      const tl = (window.__fpCharts || []).find((c) => !c.isDisposed() && c.getDom().isConnected && (c.getDom().getAttribute("aria-label") || "").startsWith("Campaigns over time"));
      const xs = tl ? tl.getOption().xAxis[0].data : [];
      return { pick: id, rows: document.querySelectorAll('table[aria-label="Campaigns across days"] tbody tr[data-row-key]').length,
        columns: [...document.querySelectorAll('table[aria-label="Campaigns across days"] thead th')].map((th) => th.innerText.replace(/[▲▼]/g, "").trim()),
        detail: [...document.querySelectorAll(".fp-main h2")].some((h) => h.textContent === `Campaign ${id}`),
        days: xs.length, rebuilt: xs.some((x) => String(x) === `${rebuilt}\nbaseline rebuilt`),
        header: document.querySelector('.fp-main [role="status"]')?.textContent || "" };
    }, { id: kid, rebuilt: HISTORY_REBUILT });
    for (const [name, key, selector] of DAYS_TABLES) m.tables.push({ name, key, table: await tableAt(page, selector) });
    m.campaign_days_charts = await chartTexts(page, DAYS_CHARTS);
    await shot("campaigns-days", { fullPage: true });
  }
  // Threat IPs (0.5.0): Show All, the first source IP's panel, then the first listed or rare address's hits
  await tab(page, "Threat IPs");
  await page.waitForSelector(".fp-threat-tiles .fp-tile", { timeout: 60000 });
  await page.selectOption('.fp-main select[aria-label="Show"]', "all");
  await page.waitForFunction(() => document.querySelector('.fp-threat-tiles button.fp-tile[aria-pressed="true"] .label')?.textContent === "Source IPs"
    && !!document.querySelector('table[aria-label="Source IPs"] tbody tr[data-row-key]'), null, { timeout: 60000 });
  await settle(page);
  const first = page.locator('table[aria-label="Source IPs"] tbody tr[data-row-key]').first();
  const ip = await first.getAttribute("data-row-key");
  m.threats_pick = ip;
  await first.click();
  await page.waitForFunction((ip) => document.querySelector("[data-split-panel] h2")?.textContent === ip && !!document.querySelector('table[aria-label^="Sessions of"]'), ip, { timeout: 60000 });
  await settle(page);
  m.threat_tiles = await threatTiles(page);
  m.threat_panel = await panelBox(page, "[data-split-panel]");
  // the panel's activity chart is below its sessions: scrolled into view, so the chart has drawn at its size
  await page.evaluate(() => document.querySelector('[data-split-panel] [aria-label^="Activity of "]')?.scrollIntoView({ block: "center" }));
  await settle(page);
  m.threat_charts = await chartTexts(page);
  const addr = page.locator('table[aria-label="Listed and rare addresses"] tbody tr[data-row-key]').first();
  if (await addr.count()) {
    await addr.click();
    await page.waitForSelector('table[aria-label^="Hits of"]', { timeout: 60000 });
    await settle(page);
  }
  for (const [name, key, selector, panel] of THREAT_TABLES) {
    if (key === "threats_hits" && !(await page.locator(selector).count())) continue; // (no address in the run)
    m.tables.push({ name, key, panel: !!panel, table: await tableAt(page, selector, { panel }) });
  }
  // the screenshot shows the panel from its heading (WP3c-R4: the activity chart's scroll above had moved it)
  await panelToTop(page);
  await settle(page);
  m.threat_panel_top = await panelHeading(page);
  await shot("threats", { fullPage: true });
  await tab(page, "Settings");
  await settle(page, "#fp-set-source");
  const spin = await spinWidth(page);
  m.spin_px = spin;
  m.settings = [];
  const source = page.locator("#fp-set-source");
  const was = await source.inputValue();
  for (const v of await source.evaluate((s) => [...s.options].map((o) => o.value))) {
    await source.selectOption(v);
    await page.waitForTimeout(200);
    m.settings.push(...(await settingsFields(page, spin)).map((x) => ({ ...x, source: v })));
    if (v === was) await shot("settings", { fullPage: true });
  }
  await source.selectOption(was);
  // each field once per data source it shows with: those shown with every source are kept once
  const seen = new Set();
  m.settings = m.settings.filter((x) => { const k = `${x.id || x.label}|${x.kind}|${x.placeholder}|${x.value}`; if (seen.has(k)) return false; seen.add(k); return true; });
  await tab(page, "Network graph");
  // the default scope, then every source IP (the labels placed for the view, 200 ms after it keeps still)
  for (const [scope, key, name] of [["Anomalous source IPs", "graph", "graph"], ["All source IPs", "graph_all", "graph-all"]]) {
    // (a click lays the graph out again, the scope shown included: wait for the new renderer)
    await page.waitForFunction(() => !!window.__fpSigma && !!document.querySelector(".fp-graph canvas"), null, { timeout: 120000 });
    await page.evaluate(() => { window.__lcSigmaBefore = window.__fpSigma; });
    await page.click(`.fp-seg button:text-is("${scope}")`);
    await page.waitForFunction((sc) => window.__fpSigma && window.__fpSigma !== window.__lcSigmaBefore && !!document.querySelector(".fp-graph canvas")
      && [...document.querySelectorAll(".fp-seg button")].some((b) => b.textContent === sc && b.getAttribute("aria-pressed") === "true")
      && /source IPs · [\d,]+ sessions/.test(document.querySelector(".fp-main").innerText) && !/Laying out/.test(document.querySelector(".fp-main").innerText), scope, { timeout: 120000 });
    await settle(page, ".fp-graph canvas");
    await page.waitForTimeout(1500);
    m[key] = await graphLabels(page);
    m[key].scope = scope;
    await shot(name);
  }
  await page.click('.fp-seg button:text-is("Anomalous source IPs")');
  m.failures = judge(m);
  m.pass = !m.failures.length;
  return m;
}

/**
 * One window width of the External step (WP3c), on a page prepared with the inbound demo: Threat IPs, scope External, Show
 * All, the first source IP's panel; the tiles, the source table with the panel, the panel's sessions, its box and charts,
 * and the inbound columns (externalScope).
 */
async function measureExternal(page, width, { shots = null, tag = "" } = {}) {
  const m = { width, step: "external", theme: await page.evaluate(() => document.querySelector(".fp-root").getAttribute("data-theme")) };
  await tab(page, "Threat IPs");
  await page.waitForSelector('[aria-label="Source IPs counted"] button', { timeout: 60000 });
  await page.click('[aria-label="Source IPs counted"] button:text-is("External")');
  await page.selectOption('.fp-main select[aria-label="Show"]', "all");
  // the External table drawn: any one of its inbound columns (which of them are there is for the judge to say)
  await page.waitForFunction(({ table, cols }) => document.querySelector('[aria-label="Source IPs counted"] button[aria-pressed="true"]')?.textContent === "External"
    && document.querySelector('.fp-threat-tiles button.fp-tile[aria-pressed="true"] .label')?.textContent === "Source IPs"
    && [...document.querySelectorAll(`${table} thead th`)].some((th) => cols.some((c) => th.innerText.includes(c)))
    && !!document.querySelector(`${table} tbody tr[data-row-key]`), { table: SOURCE_TABLE, cols: EXTERNAL_COLUMNS }, { timeout: 60000 });
  await settle(page);
  const first = page.locator(`${SOURCE_TABLE} tbody tr[data-row-key]`).first();
  const ip = await first.getAttribute("data-row-key");
  m.threats_pick = ip;
  await first.click();
  await page.waitForFunction((ip) => document.querySelector("[data-split-panel] h2")?.textContent === ip && !!document.querySelector('table[aria-label^="Sessions of"]'), ip, { timeout: 60000 });
  // (the same source IP as in the case before: its panel kept that case's scroll to the activity chart)
  await panelToTop(page);
  await settle(page);
  m.external = await externalScope(page);
  m.threat_tiles = await threatTiles(page);
  m.threat_panel = await panelBox(page, "[data-split-panel]");
  m.tables = [];
  for (const [name, key, selector, panel] of THREAT_TABLES.slice(0, 2)) m.tables.push({ name: `${name} (External)`, key: `${key}_external`, panel: !!panel, table: await tableAt(page, selector, { panel }) });
  m.threat_panel_top = await panelHeading(page);
  if (shots) {
    fs.mkdirSync(shots, { recursive: true });
    await page.mouse.move(1, 1);
    await page.waitForFunction(() => !document.querySelector(".fp-toast"), null, { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(shots, `${tag}threats-external.png`), fullPage: true });
  }
  await page.evaluate(() => document.querySelector('[data-split-panel] [aria-label^="Activity of "]')?.scrollIntoView({ block: "center" }));
  await settle(page);
  m.threat_charts = await chartTexts(page);
  m.failures = judge(m);
  m.pass = !m.failures.length;
  return m;
}

async function main() {
  let chromium;
  try { ({ chromium } = require("playwright")); } catch {
    console.error("ui_layout_check: Playwright is not installed (npm i -g playwright && npx playwright install chromium)");
    process.exit(2);
  }
  const argv = process.argv.slice(2);
  const option = (name) => { const i = argv.indexOf(name); return i < 0 ? null : argv.splice(i, 2)[1]; };
  const JSON_OUT = option("--json"), SHOTS = option("--shots"), SCALE = Number(option("--scale") || 1);
  const PAGES = path.resolve(argv[0] || path.join(__dirname, "..", "fortiprint", "appserver", "static", "pages"));
  if (!fs.existsSync(path.join(PAGES, "fortiprint.js"))) {
    console.error(`ui_layout_check: no fortiprint.js in ${PAGES} (run npm run build first, or name a built pages folder)`);
    process.exit(2);
  }
  let files, inbound, server, raw, plantDir;
  try {
    files = demoSessions(); inbound = inboundSessions(); server = await serve(PAGES);
    // the raw-log variant (WP8): the demo's live log (written by demoSessions) and the planted lines, in a folder of their own
    plantDir = fs.mkdtempSync(path.join(os.tmpdir(), "fortiprint-layout-intel-"));
    raw = [path.join(process.env.FORTIPRINT_DEMO || path.join(os.tmpdir(), "fortiprint-demo-seed7"), "live.log"), plantedLog(plantDir)];
  } catch (e) { console.error(`ui_layout_check: cannot start: ${e.message}`); process.exit(2); }
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch();
  const out = { pages: PAGES, fortiprint_js_sha256: crypto.createHash("sha256").update(fs.readFileSync(path.join(PAGES, "fortiprint.js"))).digest("hex"), demo: files,
                inbound_demo: inbound, intel_live: raw, cases: [], external_cases: [], intel_cases: [] };
  const CASES = [[1600, "light"], [1280, "light"], [1600, "dark"]];
  const errors = [];
  // a page with its own storage (a fresh database), prepared with `sessions`
  const newPage = async (sessions, how = prepare) => {
    const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: SCALE, colorScheme: "light" });
    await ctx.addInitScript(() => {
      window.$C = { LOCALE: "en-US", USERNAME: "layout-check", APP: "fortiprint", MRSPARKLE_ROOT_PATH: "", MRSPARKLE_PORT_NUMBER: location.port };
      try { localStorage.setItem("fortiprint:theme", "light"); } catch { /* storage blocked */ }
    });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(`${base}/#data`);
    await page.waitForSelector(".fp-tab", { timeout: 60000 });
    return { ctx, page, prepare: await how(page, sessions) };
  };
  const setCase = async (page, width, theme) => {
    await page.setViewportSize({ width, height: 1000 });
    const now = await page.evaluate(() => document.querySelector(".fp-root").getAttribute("data-theme"));
    if (now !== theme) await page.click('.fp-iconbtn[title="Toggle light/dark"]');
    await page.waitForTimeout(500);
  };
  try {
    const { ctx, page, prepare: steps } = await newPage(files);
    out.prepare = steps;
    // the seeded campaign history (Across days, WP5), written once the demo is analysed
    out.history_seeded = await seedHistory(page, JSON.parse(fs.readFileSync(HISTORY_FIXTURE, "utf8")));
    for (const [width, theme] of CASES) {
      await setCase(page, width, theme);
      out.cases.push(await measureAll(page, width, { shots: SHOTS, tag: `${theme}-${width}-`, seeded: !!out.history_seeded }));
    }
    await ctx.close();
    // the External scope (WP3c), on the inbound demo
    const ex = await newPage(inbound);
    out.external_prepare = ex.prepare;
    for (const [width, theme] of CASES) {
      await setCase(ex.page, width, theme);
      out.external_cases.push(await measureExternal(ex.page, width, { shots: SHOTS, tag: `${theme}-${width}-` }));
    }
    await ex.ctx.close();
    // threat intel (WP8), on a raw-log run with the typed list
    const ri = await newPage(files, (page) => prepareRaw(page, files, raw));
    out.intel_prepare = ri.prepare;
    for (const [width, theme] of CASES) {
      await setCase(ri.page, width, theme);
      out.intel_cases.push(await measureIntel(ri.page, width, { shots: SHOTS, tag: `${theme}-${width}-` }));
    }
    await ri.ctx.close();
  } catch (e) {
    out.error = String(e.stack || e).slice(0, 2000);
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(plantDir, { recursive: true, force: true });
  }
  out.page_errors = errors;
  out.pass = !out.error && !errors.length && !!out.history_seeded && out.cases.length === 3 && out.cases.every((c) => c.pass && c.campaigns_days)
    && out.external_cases.length === 3 && out.external_cases.every((c) => c.pass) && out.intel_cases.length === 3 && out.intel_cases.every((c) => c.pass);
  if (JSON_OUT) fs.writeFileSync(JSON_OUT, JSON.stringify(out, null, 1));
  for (const c of out.cases) {
    const h = c.histograms.map((x) => `${x.min_nonempty_px ?? "-"} px`).join("/");
    const more = [...(c.tables || []).map((x) => `${x.name} ${x.table?.scrollWidth}/${x.table?.clientWidth} px${x.table?.hint?.shown ? " (hint)" : ""}`),
      ...(c.threat_tiles?.present ? [`Threat IPs tiles ${c.threat_tiles.per_row.join("+")} in ${c.threat_tiles.rows} row(s), panel ${c.threat_panel?.width ?? "-"} px`] : []),
      ...(c.threat_charts ? [`Threat IPs charts ${c.threat_charts.map((x) => `${x.width} px ${x.cut.length} cut ${x.overlaps.length} overlapping`).join(" / ")}`] : []),
      ...(c.campaigns ? [`Campaigns ${c.campaigns.rows} listed, ${c.campaigns.columns.length} columns, timelines ${(c.campaign_charts || []).map((x) => `${x.width} px ${x.cut.length} cut ${x.overlaps.length} overlapping`).join(" / ")}`] : []),
      ...(c.campaigns_days ? [`Across days ${c.campaigns_days.rows} listed over ${c.campaigns_days.days} days${c.campaigns_days.rebuilt ? " (rebuild marked)" : ""}, timelines ${(c.campaign_days_charts || []).map((x) => `${x.width} px ${x.cut.length} cut ${x.overlaps.length} overlapping`).join(" / ")}`] : [])].join(", ");
    console.log(`${c.pass ? "pass" : "FAIL"}  ${c.theme} ${c.width} px  shortest bars ${h}  table ${c.table?.scrollWidth}/${c.table?.clientWidth} px${c.table?.hint?.shown ? " (hint)" : ""}  ${more}  `
      + `fields cut ${c.settings.filter((s) => s.placeholder_cut || s.value_cut).length}/${c.settings.length}  graph label overlaps ${c.graph?.overlapping_pairs?.length ?? "-"} (all source IPs ${c.graph_all?.overlapping_pairs?.length ?? "-"}), text under nodes ${c.graph?.text_under_nodes?.length ?? "-"}/${c.graph_all?.text_under_nodes?.length ?? "-"}`);
    for (const f of c.failures) console.log(`      ${f}`);
  }
  for (const c of out.external_cases) {
    const cols = (c.external?.columns || []).map((x) => `${x.name} ${x.found ? `${x.width} px` : "missing"}`).join(", ");
    console.log(`${c.pass ? "pass" : "FAIL"}  ${c.theme} ${c.width} px  Threat IPs External: ${c.external?.rows ?? 0} external source IPs, panel ${c.external?.panel?.title ?? "-"} (${c.threat_panel?.width ?? "-"} px); `
      + `${(c.tables || []).map((x) => `${x.name} ${x.table?.scrollWidth}/${x.table?.clientWidth} px${x.table?.hint?.shown ? " (hint)" : ""}`).join(", ")}; columns: ${cols}; `
      + `rows at most ${Math.max(0, ...(c.external?.row_lines || []).map((r) => r.lines))} lines; `
      + `tiles ${c.threat_tiles?.per_row?.join("+") ?? "-"}; charts ${(c.threat_charts || []).map((x) => `${x.width} px ${x.cut.length} cut ${x.overlaps.length} overlapping`).join(" / ")}`);
    for (const f of c.failures) console.log(`      ${f}`);
  }
  for (const c of out.intel_cases) {
    const it = c.intel || {};
    console.log(`${c.pass ? "pass" : "FAIL"}  ${c.theme} ${c.width} px  Threat IPs threat intel: tile ${it.tile?.value ?? "-"} (${it.tile?.note ?? "-"}); Intel column ${it.intel_width ?? "-"} px, `
      + `${it.rows ?? 0} rows, ${(it.listed_rows || []).length} listed (${(it.listed_rows || []).slice(0, 6).join(", ")}); contact-only ${CONTACT_ONLY}: ${it.contact_only ? `${it.contact_only.first} / ${it.contact_only.intel}` : "missing"}; `
      + `${(c.tables || []).map((x) => `${x.name} ${x.table?.scrollWidth}/${x.table?.clientWidth} px${x.table?.hint?.shown ? " (hint)" : ""}`).join(", ")}; `
      + `tiles ${c.threat_tiles?.per_row?.join("+") ?? "-"}, panel ${c.threat_panel?.width ?? "-"} px; `
      + `graph: ${c.intel_graph?.listed?.length ?? 0} listed node(s) (${(c.intel_graph?.listed || []).join(", ")}), ring ${c.intel_graph?.ring_px ?? 0} px, legend ${c.intel_graph?.legend ? "yes" : "no"}`);
    for (const f of c.failures) console.log(`      ${f}`);
  }
  if (out.error) console.log(`      could not check: ${out.error.split("\n")[0]}`);
  if (errors.length) console.log(`      page errors: ${errors.join("; ")}`);
  if (!out.history_seeded) console.log("      the campaign history could not be seeded (no database holding the run)");
  console.log(`${out.pass ? "pass" : "FAIL"}: histograms, Anomalies, Patterns, Campaigns (This run, Across days) and Threat IPs tables, Campaigns timelines, Threat IPs tiles, panel and chart texts, Settings fields and labels, ${out.cases.filter((c) => c.pass).length} of 3 cases; `
    + `Threat IPs External scope ${out.external_cases.filter((c) => c.pass).length} of 3 cases; threat intel (raw logs) ${out.intel_cases.filter((c) => c.pass).length} of 3 cases `
    + `(fortiprint.js ${out.fortiprint_js_sha256.slice(0, 8)})`);
  process.exit(out.error ? 2 : out.pass ? 0 : 1);
}

module.exports = { patchBundle, stored, seedHistory, DAYS_TABLES, DAYS_CHARTS, histograms, timeline, tableAt, anomaliesTable, PATTERN_TABLES, CAMPAIGN_TABLES, CAMPAIGN_CHARTS, THREAT_TABLES, THREAT_CHARTS, threatTiles, panelBox, chartTexts, spinWidth, settingsFields, graphLabels, judge, measureAll, prepare, serve, demoSessions,
  EXTERNAL_COLUMNS, externalScope, measureExternal, inboundSessions, HIST, MIN_BAR, prepareRaw, intelCells, measureIntel, plantedLog, INTEL_TYPED };
if (require.main === module) main();
