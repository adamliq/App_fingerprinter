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
//  10. every tab in the first page's pass (0.5.0, WP11): the Overview's tiles (the nine in order, Threat intel and Campaigns
//      after "Source IPs affected" and clickable, no text cut, every tile inside a row of tiles that wraps rather than
//      scroll) and its tables (CLUSTER groups, Analyst validation); Data & baseline (its tables, the live load's threat-intel
//      line, its fields by the rules of 3, a select's arrow measured in Chromium); Vector DB's tables; the Embedding map
//      (drawn, every text inside it); the Anomalies session panel (nothing in it wider than it); Destinations twice: opened
//      by the Threat IPs panel's "Its destinations" (the pairs, filter src:{ip}, every row that source IP), then every
//      destination; each table by the rules of 2. Bar charts (Source IPs ranked, Source IPs per pattern, Threat IPs' Source
//      IPs over time, Flows over time and a source IP's activity): every bar holding a value at least 2 px long.
//  11. a run with no flagged session (0.5.0, WP11): in a fourth page (its own storage), the demo's baseline built, then
//      thresholds no session crosses (OUTLIER below -1, CLUSTER needing 1,000 source IPs) saved in Settings, the live day
//      and Analyse (0 anomalies); the Overview's tiles; Patterns lists every pattern (none flagged, the attack sessions'
//      matches as not flagged) and its drill-down; Campaigns says "No flagged sessions, so no campaigns." (This run) and
//      "No flagged sessions are kept yet ..." (Across days); Threat IPs' default view says "No flagged source IPs and no
//      listed contacts in this run." with "Show all {n}", which lists the n source IPs, all "not flagged", the first one's
//      panel beside them; by the rules of 2 and 5, at the same three widths and themes.
//  12. the Network graph's filter and Save image (0.5.1), on the third page (threat intel) after 9: Listed only ticked, every
//      node graphfilter.js hides has its isHidden state on the renderer and no other, the counts line says "Filter shows";
//      Save image (PNG) without the filter at the width offered first (3840 px, 4K) and with it at 1920 px: each a PNG download
//      of the width asked (the height in the graph box's proportion, and the footer), with the graph drawn (ink in the
//      graph's part of the image), the listed ring's colour in the filtered one, and less ink for its size with the filter
//      than without; then the filter reset. At 1600 px light only
//      (the case of the screenshots; the other cases repeat nothing the image depends on but the box's size).
// Exits 0 when every case passes, 1 when one fails, 2 when it cannot run.
//
// usage: node tools/ui_layout_check.cjs [pages folder] [--json result.json] [--shots folder] [--scale 2]
//        [--only main,external,intel,noflag] (a developer's shortcut: only those pages, and the result says so)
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
const DEST_WAIT_MS = 60000; // how long "Its destinations" and the no-flag Show all may take to settle before the judge says so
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
    // the graph on screen: new Sigma(graph, container.current, sigmaOptions(t, graph)) (the renderer of a saved image is
    // built in an off-screen box, not a ref's .current, so it is not matched)
    .replace(/([\w$]+)=new ([\w$]+)\(([\w$]+),([\w$]+)\.current,([\w$]+)\(([\w$]+),([\w$]+)\)\)/g, (m, v, c, g, r, o, t, g2) => {
      sigma++;
      return `${v}=window.__fpSigma=new ${c}(${g},${r}.current,${o}(${t},${g2}))`;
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
 * A row of tiles (0.5.0: Threat IPs' nine, and the Overview's with its two new tiles): each tile's box against the row of
 * tiles, and each part (label, value, note) against its tile: cut (wider than its box, or out of the tile), the rows the
 * tiles take, and whether each tile is a button (clickable).
 */
const tilesAt = (page, selector) => page.evaluate((selector) => {
  const box = document.querySelector(selector);
  if (!box) return { present: false };
  const bb = box.getBoundingClientRect();
  const tiles = [...box.querySelectorAll(":scope > .fp-tile")].map((t) => {
    const r = t.getBoundingClientRect();
    const parts = [...t.querySelectorAll(":scope > .label, :scope > .value, :scope > .note")].map((p) => {
      const pr = p.getBoundingClientRect();
      return { part: p.className, text: p.innerText.trim(), cut: p.scrollWidth > p.clientWidth + 1 || pr.right > r.right + 0.5 || pr.left < r.left - 0.5 || pr.bottom > r.bottom + 0.5 };
    });
    const lab = t.querySelector(":scope > .label");
    return { label: lab?.innerText.trim() || null, value: t.querySelector(":scope > .value")?.innerText.trim() ?? null,
      button: t.localName === "button", top: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height),
      // where the label starts in its tile (px from the tile's top): a row's tiles start their text at one height
      label_at: lab ? Math.round((lab.getBoundingClientRect().top - r.top) * 10) / 10 : null,
      inside: r.left >= bb.left - 0.5 && r.right <= bb.right + 0.5, cut: parts.filter((x) => x.cut).map((x) => `${x.part}: ${x.text}`) };
  });
  const tops = [...new Set(tiles.map((t) => t.top))];
  // a row whose tiles start their labels at different heights (WP11: a tile that is a button centred its text in the
  // row's height, beside tiles that start at the top)
  const misaligned = tops.map((y) => tiles.filter((t) => t.top === y && t.label_at !== null)).filter((row) => row.length > 1
    && Math.max(...row.map((t) => t.label_at)) - Math.min(...row.map((t) => t.label_at)) > 1).map((row) => row.map((t) => `${t.label} ${t.label_at} px`).join(", "));
  return { present: true, width: Math.round(bb.width), overflows: box.scrollWidth > box.clientWidth + 1, tiles: tiles.length, rows: tops.length,
    per_row: tops.map((y) => tiles.filter((t) => t.top === y).length), misaligned, detail: tiles };
}, selector);
/** Threat IPs' tiles (0.5.0). */
const threatTiles = (page) => tilesAt(page, ".fp-threat-tiles");
/**
 * The Overview's tiles (0.5.0, WP11): the 0.4.1 seven with the two new ones after "Source IPs affected" (spec 2.7), the new
 * ones clickable (buttons) unless they read "–" or "off".
 */
const OVERVIEW_TILE_SELECTOR = ".fp-main .fp-tiles:not(.fp-threat-tiles)";
const OVERVIEW_TILES = ["Sessions analysed", "Anomalous sessions", "Attack assessment", "OUTLIER", "CLUSTER groups", "Source IPs affected", "Threat intel", "Campaigns", "Baseline"];
const overviewTiles = (page) => tilesAt(page, OVERVIEW_TILE_SELECTOR);

/**
 * Every table the tab shows now (DataTable's .fp-table-wrap inside .fp-main, drawn), each measured by tableAt (WP11: every
 * tab by the same rules). A table is named by its aria-label, else by the heading over it (h3, then its card's h2).
 */
async function tablesShown(page, prefix, { skip = [] } = {}) {
  const found = await page.evaluate(() => {
    document.querySelectorAll("[data-lc-table]").forEach((w) => w.removeAttribute("data-lc-table"));
    return [...document.querySelectorAll(".fp-main .fp-table-wrap")].filter((w) => w.offsetParent !== null).map((w, i) => {
      w.setAttribute("data-lc-table", String(i));
      const label = w.querySelector(":scope > table")?.getAttribute("aria-label");
      let head = null;
      for (let el = w; el && !head && !el.matches(".fp-main"); el = el.parentElement) head = el.querySelector(":scope > h3")?.innerText.trim() || null;
      return { i, name: label || head || w.closest(".fp-card")?.querySelector("h2")?.innerText.trim() || `table ${i + 1}` };
    });
  });
  const out = [];
  for (const { i, name } of found) {
    if (skip.some((s) => (s instanceof RegExp ? s.test(name) : s === name))) continue;
    out.push({ name: `${prefix}: ${name}`, key: `${prefix.toLowerCase().replace(/[^a-z0-9]+/g, "_")}_${i}`, table: await tableAt(page, `[data-lc-table="${i}"]`) });
  }
  return out;
}

/**
 * The bar charts whose aria-label matches (0.5.0, WP11: "charts keep the minimum bar rule"): every bar holding a value above
 * 0 is drawn at least MIN_BAR px long in its value's direction (height for upright bars, width for lying ones), stacked
 * segments each on their own.
 */
const barSizes = (page, src, min) => page.evaluate(({ src, min }) => {
  const re = new RegExp(src);
  return (window.__fpCharts || []).filter((c) => !c.isDisposed() && c.getDom().isConnected && re.test(c.getDom().getAttribute("aria-label") || "")).map((c) => {
    const small = [];
    let bars = 0, shortest = null;
    c.getModel().eachSeriesByType("bar", (s) => {
      const d = s.getData();
      const lying = s.coordinateSystem?.getBaseAxis?.()?.dim === "y";
      const dim = d.mapDimension(lying ? "x" : "y");
      for (let i = 0; i < d.count(); i++) {
        const v = Number(d.get(dim, i));
        if (!(v > 0)) continue;
        bars++;
        const el = d.getItemGraphicEl(i);
        let px = 0;
        if (el && !el.invisible && !el.ignore && el.shape) {
          const b = el.getBoundingRect().clone();
          const m = el.getComputedTransform();
          if (m) b.applyTransform(m);
          px = Number((lying ? b.width : b.height).toFixed(2));
        }
        shortest = shortest === null ? px : Math.min(shortest, px);
        if (px < min) small.push(`${s.name || "bars"} #${i} (${v}): ${px} px`);
      }
    });
    return { label: (c.getDom().getAttribute("aria-label") || "").split(":")[0], bars, shortest, small };
  });
}, { src: src.source, min });
const BAR_CHARTS = /^(Source IPs ranked|Source IPs per pattern|Source IPs over time|Flows over time|Activity of )/;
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

/**
 * Chromium's select arrow (WP11): the width a select gives up to its arrow, measured on a select sized by its option (as the
 * Data tab's Range select is): its box less its borders, padding and the option's text. The fixed 24 px of 0.4.1 was 4 px
 * more than Chromium gives here, so a select that shows "Last 24 hours" whole was judged cut.
 */
const selectArrow = (page) => page.evaluate((fallback) => {
  const host = document.querySelector(".fp-main") || document.body;
  const row = document.createElement("div");
  row.className = "fp-row";
  Object.assign(row.style, { position: "absolute", left: "-9999px", top: "0" });
  row.innerHTML = '<label class="fp-field">x<select class="fp-input"><option>Mmmmmmmmmm 24</option></select></label>';
  host.appendChild(row);
  const sel = row.querySelector("select"), s = getComputedStyle(sel);
  const c = document.createElement("canvas").getContext("2d");
  c.font = `${s.fontStyle} ${s.fontWeight} ${s.fontSize} ${s.fontFamily}`;
  const edges = ["borderLeftWidth", "borderRightWidth", "paddingLeft", "paddingRight"].reduce((m, k) => m + parseFloat(s[k]), 0);
  const w = sel.getBoundingClientRect().width - edges - c.measureText(sel.options[0].text).width;
  row.remove();
  return w > 0 && w < 60 ? Math.round(w * 10) / 10 : fallback;
}, ARROW);

/** Every Settings field: its placeholder and value against its inner width (text measured with the field's own font). */
const settingsFields = (page, spin, arrow = ARROW) => page.evaluate(({ spin, arrow }) => {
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
    // a select's text against its inner width with 1 px to spare: the arrow is measured on a select sized by its option,
    // whose box Chromium sizes in whole px (WP11: "Last 24 hours" fits its select, 77.9 px of text in 77.7 px)
    if (kind !== "textarea" && value) { const vw = widthOf(el, value); r.value_px = Math.round(vw); r.value_cut = vw > inner + (kind === "select" ? 1 : 0); }
    return r;
  });
}, { spin, arrow });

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
      for (const row of tt.misaligned || []) f.push(`Threat IPs at ${m.width} px: a row of tiles starts its labels at different heights (${row})`);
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
  const ge = m.graph_export;
  if (ge) {
    const at = `Network graph filter and Save image at ${m.width} px`;
    const st = ge.states;
    if (!st.listed) f.push(`${at}: no listed node to filter on`);
    if (st.wrong.length) f.push(`${at}: Listed only: ${st.wrong.length ? st.wrong.join(", ") : ""} shown or hidden against graphfilter.js's rules`);
    if (st.hidden !== st.nodes - st.kept) f.push(`${at}: Listed only hides ${st.hidden} of ${st.nodes} nodes, not ${st.nodes - st.kept}`);
    if (!st.status) f.push(`${at}: no "Filter shows" counts line while filtering`);
    if (ge.reset_hidden) f.push(`${at}: Reset filter leaves ${ge.reset_hidden} node(s) hidden`);
    if (ge.default_width !== 3840) f.push(`${at}: the image width offered first is ${ge.default_width} px, not 3840`);
    for (const [name, im] of [["without the filter", ge.plain], ["with Listed only", ge.filtered]]) {
      if (!im.png || im.width !== im.asked) f.push(`${at}: the image ${name} is ${im.png ? `${im.width} px wide` : "not a PNG"}, not ${im.asked} px`);
      if (!/^fortiprint-graph-[a-z0-9.-]+-\d{8}-\d{4}Z\.png$/.test(im.name)) f.push(`${at}: the file ${name} is named ${im.name}`);
      if (!(im.ink > 2000)) f.push(`${at}: the image ${name} has ${im.ink} drawn pixels in the graph's part`);
    }
    if (!(ge.filtered.ring_px > 0)) f.push(`${at}: no ring colour (${ge.colours.ring}) in the image with Listed only`);
    // the ink in proportion to the image's area (the two are saved at different widths)
    const share = (im) => im.ink / (im.width * im.width);
    if (!(share(ge.filtered) < share(ge.plain))) f.push(`${at}: the image with Listed only has ${ge.filtered.ink} drawn pixels at ${ge.filtered.width} px, not less ink than without (${ge.plain.ink} at ${ge.plain.width} px)`);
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
  // the Overview's tiles (WP11): the nine in order, the two new ones clickable, none cut, all inside a row that wraps
  const ot = m.overview_tiles;
  if (ot) {
    const at = `Overview at ${m.width} px`;
    if (!ot.present) f.push(`${at}: no tiles`);
    else {
      const labels = ot.detail.map((t) => t.label);
      if (labels.join("|") !== OVERVIEW_TILES.join("|")) f.push(`${at}: the tiles are ${labels.join(", ")}, not ${OVERVIEW_TILES.join(", ")}`);
      for (const t of ot.detail.filter((x) => ["Threat intel", "Campaigns"].includes(x.label))) {
        if (!t.button && !["–", "off"].includes(t.value)) f.push(`${at}: the ${t.label} tile (${t.value}) is not a button`);
      }
      if (ot.overflows || ot.detail.some((t) => !t.inside)) f.push(`${at}: tiles out of their row (${ot.detail.filter((t) => !t.inside).map((t) => t.label).join(", ") || "it scrolls"})`);
      for (const t of ot.detail) if (t.cut.length) f.push(`${at}: tile "${t.label}" cuts its text (${t.cut.join("; ")})`);
      for (const row of ot.misaligned || []) f.push(`${at}: a row of tiles starts its labels at different heights (${row})`);
    }
  }
  // bar charts (WP11): every bar holding a value is drawn at least MIN_BAR px long
  for (const c of m.bars || []) {
    if (c.small.length) f.push(`"${c.label}" at ${m.width} px: ${c.small.length} bar(s) holding a value drawn under ${MIN_BAR} px (${c.small.slice(0, 3).join("; ")})`);
  }
  if (m.bars_expected) {
    const seen = new Set((m.bars || []).filter((c) => c.bars > 0).map((c) => c.label));
    for (const name of m.bars_expected) if (![...seen].some((l) => l.startsWith(name))) f.push(`"${name}" at ${m.width} px: no bar chart with bars measured`);
  }
  // Destinations with the src: filter (WP11; spec 2.8): opened by Threat IPs' "Its destinations", the pairs of that source IP
  const ds = m.destinations;
  if (ds) {
    const at = `Destinations (src: filter) at ${m.width} px`;
    if (!ds.button) f.push(`${at}: the Threat IPs panel of ${ds.ip} has no "Its destinations" button`);
    else {
      if (ds.timeout) f.push(`${at}: "Its destinations" left the page on ${JSON.stringify(ds.tab)}${ds.loading ? ", still loading," : ""} after ${DEST_WAIT_MS / 1000} s, not on Destinations with its pairs drawn`);
      if (ds.filter !== `src:${ds.ip}`) f.push(`${at}: the filter reads ${JSON.stringify(ds.filter)}, not "src:${ds.ip}"`);
      if (ds.kind !== "Source → destination pairs") f.push(`${at}: the kind shown is ${JSON.stringify(ds.kind)}, not the pairs`);
      if (!ds.rows) f.push(`${at}: no pair listed`);
      if (ds.other_sources.length) f.push(`${at}: ${ds.other_sources.length} row(s) of another source IP (${ds.other_sources.slice(0, 3).join(", ")})`);
    }
  }
  // Data & baseline (WP11): the live load's threat-intel line (spec 2.10)
  if (m.data && !m.data.intel_line) f.push(`Data & baseline at ${m.width} px: no threat-intel line under the live load`);
  // Embedding map (WP11): the map drawn, every text inside it, none over another above the plot
  const mp = m.map;
  if (mp) {
    const at = `Embedding map at ${m.width} px`;
    if (!mp.length) f.push(`${at}: no map drawn`);
    for (const c of mp) {
      if (c.cut.length) f.push(`${at}: "${c.label}" (${c.width} px) cuts text at its edge: ${c.cut.slice(0, 3).join("; ")}`);
      if (c.overlaps.length) f.push(`${at}: "${c.label}" draws texts over each other: ${c.overlaps.slice(0, 3).join("; ")}`);
    }
  }
  // the Anomalies session panel (WP11: panels fit)
  const ap = m.anomaly_panel;
  if (ap) {
    if (!ap.present) f.push(`Anomalies at ${m.width} px: no session panel`);
    else if (ap.overflows || ap.wider_than_panel.length) f.push(`Anomalies at ${m.width} px: the session panel of ${ap.title} holds something wider than it (${ap.wider_than_panel.slice(0, 3).join("; ") || "it scrolls sideways"})`);
  }
  // a run with no flagged session (WP11; spec 2.1 empty states): Patterns and Threat IPs still list every pattern and source,
  // Campaigns says why it has none
  const nf = m.noflag;
  if (nf) {
    const at = `No-flag run at ${m.width} px`;
    if (nf.anomalies !== "0") f.push(`${at}: the Overview's Anomalous sessions tile reads ${JSON.stringify(nf.anomalies)}, not 0`);
    if (nf.pattern_rows < NOFLAG_PATTERN_ROWS) f.push(`${at}: the pattern library lists ${nf.pattern_rows} patterns, not every one (${NOFLAG_PATTERN_ROWS})`);
    if (nf.flagged_cells.some((x) => x !== "0")) f.push(`${at}: a pattern's Flagged cell is not 0 (${nf.flagged_cells.join(", ")})`);
    if (!(nf.not_flagged > 0)) f.push(`${at}: no pattern match listed as not flagged`);
    if (nf.campaigns_run !== NOFLAG_CAMPAIGNS) f.push(`${at}: Campaigns (This run) reads ${JSON.stringify(nf.campaigns_run)}, not "${NOFLAG_CAMPAIGNS}"`);
    if (nf.campaigns_days !== null && nf.campaigns_days !== NOFLAG_DAYS) f.push(`${at}: Campaigns (Across days) reads ${JSON.stringify(nf.campaigns_days)}, not "${NOFLAG_DAYS}"`);
    if (nf.threats_empty !== NOFLAG_THREATS) f.push(`${at}: Threat IPs' default view reads ${JSON.stringify(nf.threats_empty)}, not "${NOFLAG_THREATS}"`);
    if (!nf.show_all || nf.show_all !== `Show all ${nf.sources}`) f.push(`${at}: the button is ${JSON.stringify(nf.show_all)}, not "Show all ${nf.sources}"`);
    if (nf.show_all) {
      if (nf.show_all_timeout) f.push(`${at}: Show all did not settle in ${DEST_WAIT_MS / 1000} s (the default view's empty state, or the source table still loading)`);
      if (nf.show_all_view !== "All" || nf.show_all_tile !== "Source IPs") {
        f.push(`${at}: Show all opened the ${JSON.stringify(nf.show_all_view)} view (tile pressed: ${nf.show_all_tile ? JSON.stringify(nf.show_all_tile) : "none"}) with ${nf.rows_all} rows, not "All" (the Source IPs tile) with ${nf.sources}`);
      }
    }
    if (nf.rows_all !== Number(String(nf.sources).replace(/,/g, ""))) f.push(`${at}: Show all lists ${nf.rows_all} source IPs, not ${nf.sources}`);
    if ((nf.flagged_rows || []).length) f.push(`${at}: ${nf.flagged_rows.length} source IP row(s) not "not flagged" (${nf.flagged_rows.slice(0, 3).join(", ")})`);
  }
  for (const s of m.data_fields || []) {
    if (s.placeholder_cut) f.push(`Data & baseline at ${m.width} px: placeholder "${s.placeholder}" of "${s.label}" is cut (${s.placeholder_px} px of text in ${s.inner} px)`);
    if (s.value_cut) f.push(`Data & baseline at ${m.width} px: value "${s.value}" of "${s.label}" is cut (${s.value_px} px of text in ${s.inner} px)`);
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
  if (width === 1600 && m.theme === "light") m.graph_export = await graphExport(page, shots, tag);
  m.failures = judge(m);
  m.pass = !m.failures.length;
  return m;
}

/** The ink of a saved graph image: pixels unlike the surface in the graph's part (above the footer), and those of a colour. */
async function imageInk(page, file, { surface, ring, graphHeight }) {
  const b64 = fs.readFileSync(file).toString("base64");
  return page.evaluate(async ({ b64, surface, ring, graphHeight }) => {
    const img = await createImageBitmap(await (await fetch(`data:image/png;base64,${b64}`)).blob());
    const c = new OffscreenCanvas(img.width, img.height), x = c.getContext("2d");
    x.drawImage(img, 0, 0);
    const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
    const [sr, sg, sb] = hex(surface), rc = ring ? hex(ring) : null;
    const d = x.getImageData(0, 0, img.width, Math.min(img.height, graphHeight)).data;
    let ink = 0, ringPx = 0;
    for (let i = 0; i < d.length; i += 4) {
      if (Math.abs(d[i] - sr) + Math.abs(d[i + 1] - sg) + Math.abs(d[i + 2] - sb) > 24) ink++;
      if (rc && Math.abs(d[i] - rc[0]) + Math.abs(d[i + 1] - rc[1]) + Math.abs(d[i + 2] - rc[2]) < 30) ringPx++;
    }
    return { width: img.width, height: img.height, ink, ring_px: ringPx };
  }, { b64, surface, ring, graphHeight });
}

/** 12: the Network graph's filter (Listed only) on the renderer's states, and Save image (PNG) with and without it. */
async function graphExport(page, shots, tag) {
  const r = { };
  const box = await page.evaluate(() => { const b = document.querySelector(".fp-graph").getBoundingClientRect(); return { w: b.width, h: b.height }; });
  const colours = await page.evaluate(() => {
    const cs = getComputedStyle(document.querySelector(".fp-root"));
    return { surface: cs.getPropertyValue("--surface-1").trim(), ring: getComputedStyle(document.querySelector(".fp-graph")).getPropertyValue("--fp-intel").trim() };
  });
  r.colours = colours;
  const save = async (name, width) => {
    await page.selectOption('.fp-main select[aria-label="Image width"]', String(width));
    const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 120000 }), page.click('.fp-main button:has-text("Save image (PNG)")')]);
    const file = path.join(shots || os.tmpdir(), `${tag}${name}.png`);
    if (shots) fs.mkdirSync(shots, { recursive: true });
    await dl.saveAs(file);
    const bytes = fs.readFileSync(file);
    const head = { png: bytes.slice(1, 4).toString("latin1") === "PNG", width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20), bytes: bytes.length, name: dl.suggestedFilename() };
    // the graph's part of the image: the box's height at the image's ratio
    const ink = await imageInk(page, file, { surface: colours.surface, ring: colours.ring, graphHeight: Math.floor(box.h * (head.width / box.w)) });
    await page.waitForFunction(() => !document.querySelector(".fp-main button[disabled]")?.textContent.includes("Saving"), null, { timeout: 30000 });
    if (!shots) fs.unlinkSync(file);
    return { ...head, ...ink, asked: width };
  };
  // the default width first (4K), as the button saves it untouched
  r.default_width = await page.$eval('.fp-main select[aria-label="Image width"]', (el) => Number(el.value));
  r.plain = await save("graph-export-plain", r.default_width);
  await page.locator('.fp-graph-filter label:has-text("Listed only") input').check();
  await page.waitForFunction(() => /Filter shows/.test(document.querySelector(".fp-main").innerText), null, { timeout: 30000 });
  await page.waitForTimeout(500);
  r.states = await page.evaluate(() => {
    const s = window.__fpSigma, g = s.getGraph();
    const hidden = g.filterNodes((k) => s.getNodeState(k).isHidden);
    const listed = g.filterNodes((k, a) => a.data?.listed);
    // what graphfilter.js keeps with Listed only: the listed peers, the sessions that reached one, their source IPs
    const keep = new Set(listed);
    g.forEachEdge((e, a, u, v) => { if (a.data?.kind === "flow" && keep.has(v)) keep.add(u); });
    g.forEachEdge((e, a, u, v) => { if (a.data?.kind === "owns" && keep.has(v)) keep.add(u); });
    const wrong = g.filterNodes((k) => keep.has(k) === s.getNodeState(k).isHidden);
    const status = [...document.querySelectorAll(".fp-main span")].find((el) => el.textContent.startsWith("Filter shows"))?.textContent ?? null;
    return { nodes: g.order, hidden: hidden.length, listed: listed.length, kept: keep.size, wrong: wrong.slice(0, 5), status };
  });
  r.filtered = await save("graph-export-listed", 1920);
  await page.click('.fp-graph-filter button:has-text("Reset filter")');
  await page.waitForFunction(() => !/Filter shows/.test(document.querySelector(".fp-main").innerText), null, { timeout: 30000 });
  // the states follow in the view's effect, after the counts line is drawn: given 5 s
  await page.waitForFunction(() => { const s = window.__fpSigma; return !s.getGraph().someNode((k) => s.getNodeState(k).isHidden); }, null, { timeout: 5000 }).catch(() => {});
  r.reset_hidden = await page.evaluate(() => { const s = window.__fpSigma; return s.getGraph().filterNodes((k) => s.getNodeState(k).isHidden).length; });
  await page.selectOption('.fp-main select[aria-label="Image width"]', "3840");
  return r;
}

/** A screenshot for a person: no pointer over the page, no tooltip left from the measurements, no toast (they last seconds). */
const makeShot = (page, shots, tag) => async (name, opts = {}) => {
  if (!shots) return;
  fs.mkdirSync(shots, { recursive: true });
  await page.mouse.move(1, 1);
  await page.evaluate(() => (window.__fpCharts || []).forEach((c) => { if (!c.isDisposed()) c.dispatchAction({ type: "hideTip" }); }));
  await page.waitForFunction(() => !document.querySelector(".fp-toast"), null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(shots, `${tag}${name}.png`), ...opts });
};

// ---- a run with no flagged session (WP11) ----
const NOFLAG_PATTERN_ROWS = 10; // the nine PATTERNS rows, then listed_contact (the built-in list is on by default)
const NOFLAG_CAMPAIGNS = "No flagged sessions, so no campaigns.";
const NOFLAG_DAYS = "No flagged sessions are kept yet: each analysis adds its flagged sessions.";
const NOFLAG_THREATS = "No flagged source IPs and no listed contacts in this run.";
const NOFLAG_SETTINGS = { outlier_threshold: "-1", cluster_min_hosts: "1000" };

/**
 * The no-flag variant (WP11): the demo's baseline sessions and Build, then thresholds that no session crosses saved in
 * Settings (OUTLIER below -1, CLUSTER needing 1,000 source IPs), the live sessions, and Analyse: 0 anomalies, while the live
 * day's attack sessions still match their patterns (listed, not flagged).
 */
async function prepareNoFlag(page, files) {
  const steps = {};
  await page.evaluate(() => document.querySelectorAll(".fp-toast").forEach((x) => x.setAttribute("data-lc-seen", "")));
  await tab(page, "Data & baseline");
  await page.locator('.fp-main input[type="file"]').nth(0).setInputFiles(files.baseline);
  steps.baseline = await toastThen(page, /Loaded [\d,]+ sessions/);
  await page.click('.fp-main button:has-text("Build baseline")');
  steps.build = await toastThen(page, /Baseline built/);
  await tab(page, "Settings");
  await page.waitForSelector("#fp-set-outlier_threshold", { timeout: 60000 });
  for (const [k, v] of Object.entries(NOFLAG_SETTINGS)) await page.fill(`#fp-set-${k}`, v);
  await page.click('.fp-main button:has-text("Save settings")');
  steps.settings = await toastThen(page, /Settings saved/);
  await tab(page, "Data & baseline");
  await page.locator('.fp-main input[type="file"]').nth(1).setInputFiles(files.live);
  steps.live = await toastThen(page, /Loaded [\d,]+ sessions/);
  await page.click('.fp-main button.primary:has-text("Analyse")');
  steps.analyse = await toastThen(page, /anomalies in [\d,]+ sessions/);
  return steps;
}

/**
 * One window width of the no-flag step (WP11), on the page prepared with prepareNoFlag: the Overview (its tiles), Patterns
 * (every pattern row, none flagged, the not-flagged matches, the drill-down of the pattern with the most), Campaigns (This
 * run and Across days say why there is none), Threat IPs (the default view's empty state and its "Show all {n}" button,
 * then every source IP, none flagged, the first one's panel), each table by the rules of 2 and the tiles by those of 5.
 */
async function measureNoFlag(page, width, { shots = null, tag = "" } = {}) {
  const m = { width, step: "noflag", theme: await page.evaluate(() => document.querySelector(".fp-root").getAttribute("data-theme")), tables: [], bars: [] };
  const shot = makeShot(page, shots, tag);
  const nf = {};
  await tab(page, "Overview");
  await settle(page, ".fp-main canvas");
  m.overview_tiles = await overviewTiles(page);
  nf.anomalies = m.overview_tiles.detail?.find((t) => t.label === "Anomalous sessions")?.value ?? null;
  m.tables.push(...await tablesShown(page, "Overview"));
  m.bars.push(...await barSizes(page, BAR_CHARTS, MIN_BAR));
  await shot("noflag-overview", { fullPage: true });
  // Patterns: every row, the Flagged cells, the not-flagged matches; the drill-down of the pattern with the most
  await tab(page, "Patterns");
  await page.waitForSelector('table[aria-label="Pattern library"] tbody tr', { timeout: 60000 });
  await settle(page);
  const lib = await page.evaluate(() => {
    const t = document.querySelector('table[aria-label="Pattern library"]');
    const heads = [...t.querySelectorAll("thead th")].map((th) => th.innerText.replace(/[\u25b2\u25bc?]/g, "").trim());
    const fi = heads.indexOf("Flagged"), ni = heads.indexOf("Not flagged");
    const rows = [...t.querySelectorAll("tbody tr")];
    const num = (td) => Number((td?.innerText || "").replace(/[^\d,].*$/s, "").replace(/,/g, "")) || 0;
    const counts = rows.map((tr) => num(tr.children[ni]));
    return { rows: rows.length, flagged: rows.map((tr) => (tr.children[fi]?.innerText || "").trim()), not_flagged: counts.reduce((a, b) => a + b, 0), pick: counts.indexOf(Math.max(...counts)) };
  });
  Object.assign(nf, { pattern_rows: lib.rows, flagged_cells: lib.flagged, not_flagged: lib.not_flagged });
  m.tables.push({ name: "Pattern library (no flag)", key: "noflag_patterns_library", table: await tableAt(page, PATTERN_TABLES[0][2]) });
  if (lib.pick >= 0 && lib.not_flagged > 0) {
    await page.locator('table[aria-label="Pattern library"] tbody tr').nth(lib.pick).click();
    await page.waitForSelector('table[aria-label^="Sessions with"]', { timeout: 60000 });
    await page.waitForFunction(() => /Sessions [\d,]+-[\d,]+ of|No session with this pattern/.test(document.querySelector(".fp-main")?.innerText || ""), null, { timeout: 60000 });
    await settle(page);
    m.tables.push({ name: "Pattern drill-down (no flag)", key: "noflag_patterns_drill", table: await tableAt(page, PATTERN_TABLES[1][2]) });
  }
  m.bars.push(...await barSizes(page, BAR_CHARTS, MIN_BAR));
  await shot("noflag-patterns", { fullPage: true });
  // Campaigns: This run, then Across days (the campaign history is on by default)
  await tab(page, "Campaigns");
  const campaignsText = () => page.evaluate(() => {
    const said = [...document.querySelectorAll(".fp-main .fp-card p.fp-muted")].map((p) => p.innerText.trim()).filter(Boolean);
    return said.find((t) => /^No flagged sessions/.test(t)) || said.find((t) => /^No /.test(t)) || said[0] || null;
  });
  // (the view drawn, whatever it says: its scope buttons or a card's sentence; Across days is the one shown first while the
  // history is kept; the sentences are the judge's to compare)
  const drawn = () => !!document.querySelector(".fp-main .fp-seg, .fp-main .fp-card p.fp-muted") && !/Loading/.test(document.querySelector(".fp-main")?.innerText || "");
  await page.waitForFunction(drawn, null, { timeout: 60000 });
  await settle(page);
  const days = await page.locator('.fp-main .fp-seg button:text-is("Across days")').count();
  const pressed = (name) => page.waitForFunction((name) => document.querySelector('.fp-main .fp-seg button[aria-pressed="true"]')?.textContent === name
    && !!document.querySelector(".fp-main .fp-card p.fp-muted, .fp-main .fp-card table") && !/Loading/.test(document.querySelector(".fp-main")?.innerText || ""), name, { timeout: 60000 });
  if (days) {
    await page.click('.fp-main .fp-seg button:text-is("This run")');
    await pressed("This run");
  }
  await settle(page);
  nf.campaigns_run = await campaignsText();
  await shot("noflag-campaigns");
  nf.campaigns_days = null;
  if (days) {
    await page.click('.fp-main .fp-seg button:text-is("Across days")');
    await pressed("Across days");
    await settle(page);
    nf.campaigns_days = await campaignsText();
  }
  // Threat IPs: the default view (Flagged or intel) is empty and offers every source IP; then Show all
  await tab(page, "Threat IPs");
  await page.waitForSelector(".fp-threat-tiles .fp-tile", { timeout: 60000 });
  await page.selectOption('.fp-main select[aria-label="Show"]', "flagged_or_intel");
  await page.waitForFunction(() => !!document.querySelector(".fp-main .fp-empty") || !!document.querySelector('table[aria-label="Source IPs"] tbody tr[data-row-key]'), null, { timeout: 60000 });
  await settle(page);
  Object.assign(nf, await page.evaluate(() => {
    const box = document.querySelector(".fp-main .fp-empty");
    const tile = [...document.querySelectorAll(".fp-threat-tiles > .fp-tile")].find((t) => t.querySelector(":scope > .label")?.innerText.trim() === "Source IPs");
    return { threats_empty: box?.querySelector("p")?.innerText.trim() || null, show_all: box?.querySelector("button")?.innerText.trim() || null,
      sources: tile?.querySelector(":scope > .value")?.innerText.trim() || null };
  }));
  m.threat_tiles = await threatTiles(page);
  await shot("noflag-threats-default", { fullPage: true });
  if (nf.show_all) {
    await page.click(".fp-main .fp-empty button");
    // settled: the default view's empty state left, the source table's page drawn ("showing n of m"), nothing loading;
    // whatever view Show all opened, the judge compares it with "All" and every source IP (review WP11-F1)
    const settled = await waitOrFalse(page, () => {
      const card = document.querySelector('.fp-main select[aria-label="Show"]')?.closest(".fp-card"); // the source table's card (not "Source IPs over time")
      return !document.querySelector(".fp-main .fp-empty") && /^showing [\d,]+ of [\d,]+/.test(card?.querySelector('[role="status"]')?.textContent || "")
        && !/Loading/.test(document.querySelector(".fp-main")?.innerText || "");
    }, null, DEST_WAIT_MS);
    await settle(page);
    Object.assign(nf, { show_all_timeout: !settled }, await page.evaluate(() => {
      const sel = document.querySelector('.fp-main select[aria-label="Show"]');
      const view = { show_all_view: sel?.options[sel.selectedIndex]?.text ?? null,
        show_all_tile: document.querySelector('.fp-threat-tiles button.fp-tile[aria-pressed="true"] .label')?.textContent ?? null };
      const t = document.querySelector('table[aria-label="Source IPs"]');
      if (!t) return { ...view, rows_all: 0, flagged_rows: [] };
      const heads = [...t.querySelectorAll("thead th")].map((th) => th.innerText.replace(/[\u25b2\u25bc?]/g, "").trim());
      const li = heads.indexOf("Level");
      const rows = [...t.querySelectorAll("tbody tr[data-row-key]")];
      return { ...view, rows_all: rows.length, flagged_rows: rows.filter((tr) => (tr.children[li]?.innerText || "").trim() !== "not flagged").map((tr) => tr.getAttribute("data-row-key")) };
    }));
    if (nf.rows_all > 0) {
      const first = page.locator('table[aria-label="Source IPs"] tbody tr[data-row-key]').first();
      const ip = await first.getAttribute("data-row-key");
      await first.click();
      await page.waitForFunction((ip) => document.querySelector("[data-split-panel] h2")?.textContent === ip && !!document.querySelector('table[aria-label^="Sessions of"]'), ip, { timeout: 60000 });
      await panelToTop(page);
      await settle(page);
      m.threat_panel = await panelBox(page, "[data-split-panel]");
      for (const [name, key, selector, panel] of THREAT_TABLES.slice(0, 3)) {
        if (key === "threats_addresses" && !(await page.locator(selector).count())) continue; // (no listed or rare address in the run)
        m.tables.push({ name: `${name} (no flag)`, key: `${key}_noflag`, panel: !!panel, table: await tableAt(page, selector, { panel }) });
      }
      m.threat_panel_top = await panelHeading(page);
    }
    await shot("noflag-threats", { fullPage: true });
  }
  m.noflag = nf;
  m.failures = judge(m);
  m.pass = !m.failures.length;
  return m;
}

/**
 * page.waitForFunction, bounded, that answers false at its timeout instead of throwing: a view that never reaches the state
 * waited for is measured as it is and judged (a failure the judge names), not "could not check" (review WP11-F1).
 */
const waitOrFalse = (page, fn, arg, timeout = 60000) => page.waitForFunction(fn, arg, { timeout })
  .then(() => true, (e) => { if (e?.name === "TimeoutError" || /Timeout \d+ms exceeded/.test(String(e?.message))) return false; throw e; });

/**
 * Threat IPs' panel button "Its destinations" (WP11; spec 2.8): Destinations opens on the pairs with the filter src:{ip}.
 * Waits for the Destinations view to settle (its tab selected, its filter field and its table or empty state drawn, nothing
 * loading), not for the filter it should show: the filter, the kind, the rows and a view that never settles (timeout) are
 * the judge's to name (review WP11-F1).
 */
async function openDestinations(page, ip) {
  const button = page.locator('[data-split-panel] button:text-is("Its destinations")');
  if (!(await button.count())) return { ip, button: false };
  await button.first().click();
  const settled = await waitOrFalse(page, () => document.querySelector(".fp-tab[aria-selected=true]")?.textContent.startsWith("Destinations")
    && !!document.querySelector('.fp-main input[aria-label="Filter"]') && !!document.querySelector(".fp-main .fp-table, .fp-main .fp-empty")
    && !/Loading/.test(document.querySelector(".fp-main")?.innerText || ""), null, DEST_WAIT_MS);
  await settle(page);
  return page.evaluate(({ ip, settled }) => {
    const t = document.querySelector(".fp-main .fp-table");
    const heads = t ? [...t.querySelectorAll("thead th")].map((th) => th.innerText.replace(/[\u25b2\u25bc?]/g, "").trim()) : [];
    const at = heads.indexOf("Source IP");
    const rows = t ? [...t.querySelectorAll("tbody tr")].filter((tr) => !(tr.children.length === 1 && tr.children[0].colSpan > 1)) : [];
    return { ip, button: true, timeout: !settled, tab: document.querySelector(".fp-tab[aria-selected=true]")?.textContent ?? null,
      loading: /Loading/.test(document.querySelector(".fp-main")?.innerText || ""),
      filter: document.querySelector('.fp-main input[aria-label="Filter"]')?.value ?? null,
      kind: [...document.querySelectorAll('.fp-main .fp-seg button[aria-pressed="true"]')].map((b) => b.textContent).find((x) => /Destination|pairs/.test(x)) || null,
      title: document.querySelector(".fp-main .fp-card h2")?.textContent || null, rows: rows.length,
      other_sources: !t ? [] : at < 0 ? ["(no Source IP column)"] : rows.map((tr) => tr.children[at]?.innerText.trim()).filter((x) => x !== ip) };
  }, { ip, settled });
}

/** One window width: every measurement, with the theme as it is. */
async function measureAll(page, width, { shots = null, tag = "", seeded = false } = {}) {
  const m = { width, theme: await page.evaluate(() => document.querySelector(".fp-root").getAttribute("data-theme")) };
  const truth = await stored(page);
  m.thresholdKey = truth.run?.thresholds ? `OUTLIER threshold ${truth.run.thresholds.outlier}` : null;
  const shot = makeShot(page, shots, tag);
  m.tables = [];
  m.bars = [];
  await tab(page, "Overview");
  await settle(page, ".fp-main canvas");
  m.histograms = await histograms(page, truth);
  m.timeline = await timeline(page);
  // the tiles with the two new ones, the tables under the charts and the ranked bars (WP11)
  m.overview_tiles = await overviewTiles(page);
  m.tables.push(...await tablesShown(page, "Overview"));
  m.bars.push(...await barSizes(page, BAR_CHARTS, MIN_BAR));
  await shot("overview");
  // Data & baseline (WP11): its tables, the live load's threat-intel line, its fields
  await tab(page, "Data & baseline");
  await settle(page);
  m.data = await page.evaluate(() => ({ intel_line: document.querySelector("[data-intel-line]")?.innerText.trim() || null }));
  m.tables.push(...await tablesShown(page, "Data & baseline"));
  m.spin_px = await spinWidth(page);
  m.arrow_px = await selectArrow(page);
  m.data_fields = await settingsFields(page, m.spin_px, m.arrow_px);
  await shot("data", { fullPage: true });
  await tab(page, "Vector DB");
  await settle(page, ".fp-main canvas");
  m.histograms.push(...await histograms(page, truth));
  m.histograms_expected = HIST.length;
  m.tables.push(...await tablesShown(page, "Vector DB"));
  await shot("vdb", { fullPage: true });
  // Embedding map (WP11): the map drawn (PCA), every text inside it
  await tab(page, "Embedding map");
  await page.waitForFunction(() => (window.__fpCharts || []).some((c) => !c.isDisposed() && c.getDom().isConnected && (c.getDom().getAttribute("aria-label") || "").startsWith("Scatter plot of session embeddings")), null, { timeout: 120000 });
  await settle(page, ".fp-main canvas");
  m.map = await chartTexts(page, /^Scatter plot of session embeddings/);
  await shot("map");
  await tab(page, "Anomalies");
  await page.click('.fp-seg button:has-text("Anomalies")').catch(() => {});
  await page.locator(".fp-grid.split > .fp-card:first-child .fp-table tbody tr").first().click();
  await page.waitForFunction(() => /@/.test(document.querySelector(".fp-grid.split > .fp-card:nth-child(2) h2")?.textContent || ""), null, { timeout: 60000 });
  await settle(page);
  m.table = await anomaliesTable(page);
  m.anomaly_panel = await panelBox(page, ".fp-grid.split > .fp-card:nth-child(2)");
  await shot("anomalies");
  // Patterns (0.5.0): the library, then the drill-down of the pattern with the most sessions (flagged and not flagged)
  await tab(page, "Patterns");
  await page.waitForSelector('table[aria-label="Pattern library"] tbody tr', { timeout: 60000 });
  await settle(page);
  m.tables.push({ name: PATTERN_TABLES[0][0], key: PATTERN_TABLES[0][1], table: await tableAt(page, PATTERN_TABLES[0][2]) });
  m.bars.push(...await barSizes(page, BAR_CHARTS, MIN_BAR));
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
  m.bars.push(...await barSizes(page, BAR_CHARTS, MIN_BAR));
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
  // Destinations with the src: filter (WP11; spec 2.8): the panel's "Its destinations" opens the source IP's pairs; then
  // every destination (no filter), by the rules of 2
  m.destinations = await openDestinations(page, ip);
  if (m.destinations.button) {
    m.tables.push({ name: "Destinations (src: filter)", key: "destinations_src", table: await tableAt(page, ".fp-main .fp-table-wrap") });
    await shot("destinations-src", { fullPage: true });
  } else await tab(page, "Destinations"); // (judged: no "Its destinations" button)
  await page.fill('.fp-main input[aria-label="Filter"]', "");
  await page.click('.fp-main .fp-seg button:text-is("Destinations")');
  await page.waitForFunction(() => /^Destinations \(\d/.test(document.querySelector(".fp-main .fp-card h2")?.textContent || "")
    && document.querySelector('.fp-main .fp-seg button[aria-pressed="true"]')?.textContent === "Destinations"
    && !!document.querySelector(".fp-main .fp-table tbody tr") && !/Loading/.test(document.querySelector(".fp-main").innerText), null, { timeout: 60000 });
  await settle(page);
  m.tables.push({ name: "Destinations", key: "destinations", table: await tableAt(page, ".fp-main .fp-table-wrap") });
  await shot("destinations", { fullPage: true });
  m.bars_expected = ["Source IPs ranked", "Source IPs per pattern", "Source IPs over time"];
  await tab(page, "Settings");
  await settle(page, "#fp-set-source");
  const spin = await spinWidth(page);
  m.spin_px = spin;
  const arrow = await selectArrow(page);
  m.arrow_px = arrow;
  m.settings = [];
  const source = page.locator("#fp-set-source");
  const was = await source.inputValue();
  for (const v of await source.evaluate((s) => [...s.options].map((o) => o.value))) {
    await source.selectOption(v);
    await page.waitForTimeout(200);
    m.settings.push(...(await settingsFields(page, spin, arrow)).map((x) => ({ ...x, source: v })));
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
  // --only main,external,intel,noflag: the pages to check (default every one; a developer's shortcut, the check passes only
  // for the pages it ran and says which)
  const STEPS = ["main", "external", "intel", "noflag"];
  const ONLY = (option("--only") || STEPS.join(",")).split(",").map((x) => x.trim()).filter(Boolean);
  if (!ONLY.length || ONLY.some((x) => !STEPS.includes(x))) { console.error(`ui_layout_check: --only takes ${STEPS.join(", ")}`); process.exit(2); }
  const runs = (x) => ONLY.includes(x);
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
                inbound_demo: inbound, intel_live: raw, only: ONLY, cases: [], external_cases: [], intel_cases: [], noflag_cases: [] };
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
    if (runs("main")) {
      const { ctx, page, prepare: steps } = await newPage(files);
      out.prepare = steps;
      // the seeded campaign history (Across days, WP5), written once the demo is analysed
      out.history_seeded = await seedHistory(page, JSON.parse(fs.readFileSync(HISTORY_FIXTURE, "utf8")));
      for (const [width, theme] of CASES) {
        await setCase(page, width, theme);
        out.cases.push(await measureAll(page, width, { shots: SHOTS, tag: `${theme}-${width}-`, seeded: !!out.history_seeded }));
      }
      await ctx.close();
    }
    if (runs("external")) {
      // the External scope (WP3c), on the inbound demo
      const ex = await newPage(inbound);
      out.external_prepare = ex.prepare;
      for (const [width, theme] of CASES) {
        await setCase(ex.page, width, theme);
        out.external_cases.push(await measureExternal(ex.page, width, { shots: SHOTS, tag: `${theme}-${width}-` }));
      }
      await ex.ctx.close();
    }
    if (runs("intel")) {
      // threat intel (WP8), on a raw-log run with the typed list
      const ri = await newPage(files, (page) => prepareRaw(page, files, raw));
      out.intel_prepare = ri.prepare;
      for (const [width, theme] of CASES) {
        await setCase(ri.page, width, theme);
        out.intel_cases.push(await measureIntel(ri.page, width, { shots: SHOTS, tag: `${theme}-${width}-` }));
      }
      await ri.ctx.close();
    }
    if (runs("noflag")) {
      // a run with no flagged session (WP11), on the demo with thresholds that no session crosses
      const nf = await newPage(files, (page) => prepareNoFlag(page, files));
      out.noflag_prepare = nf.prepare;
      for (const [width, theme] of CASES) {
        await setCase(nf.page, width, theme);
        out.noflag_cases.push(await measureNoFlag(nf.page, width, { shots: SHOTS, tag: `${theme}-${width}-` }));
      }
      await nf.ctx.close();
    }
  } catch (e) {
    out.error = String(e.stack || e).slice(0, 2000);
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(plantDir, { recursive: true, force: true });
  }
  out.page_errors = errors;
  const whole = (list) => list.length === 3 && list.every((c) => c.pass);
  out.pass = !out.error && !errors.length
    && (!runs("main") || (!!out.history_seeded && whole(out.cases) && out.cases.every((c) => c.campaigns_days)))
    && (!runs("external") || whole(out.external_cases)) && (!runs("intel") || whole(out.intel_cases)) && (!runs("noflag") || whole(out.noflag_cases));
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
  for (const c of out.noflag_cases) {
    const n = c.noflag || {};
    console.log(`${c.pass ? "pass" : "FAIL"}  ${c.theme} ${c.width} px  no-flag run: ${n.anomalies ?? "-"} anomalies; ${n.pattern_rows ?? 0} patterns listed (Flagged ${[...new Set(n.flagged_cells || [])].join("/")}), `
      + `${n.not_flagged ?? 0} not-flagged matches; Campaigns: ${JSON.stringify(n.campaigns_run)}${n.campaigns_days ? ` / ${JSON.stringify(n.campaigns_days)}` : ""}; `
      + `Threat IPs: ${JSON.stringify(n.threats_empty)}, ${JSON.stringify(n.show_all)} -> ${n.rows_all ?? 0} rows (${(n.flagged_rows || []).length} not "not flagged"); `
      + `${(c.tables || []).map((x) => `${x.name} ${x.table?.scrollWidth}/${x.table?.clientWidth} px${x.table?.hint?.shown ? " (hint)" : ""}`).join(", ")}; `
      + `tiles: Overview ${c.overview_tiles?.per_row?.join("+") ?? "-"}, Threat IPs ${c.threat_tiles?.per_row?.join("+") ?? "-"}`);
    for (const f of c.failures) console.log(`      ${f}`);
  }
  if (out.error) console.log(`      could not check: ${out.error.split("\n")[0]}`);
  if (errors.length) console.log(`      page errors: ${errors.join("; ")}`);
  if (runs("main") && !out.history_seeded) console.log("      the campaign history could not be seeded (no database holding the run)");
  const tally = (name, list, step) => (runs(step) ? `${name} ${list.filter((c) => c.pass).length} of 3 cases` : `${name} not run`);
  console.log(`${out.pass ? "pass" : "FAIL"}: ${tally("every tab (Overview tiles, Data & baseline, Vector DB, Embedding map, Anomalies, Patterns, Campaigns (This run, Across days), Threat IPs, Destinations (src: filter and all), Settings, Network graph: tables, tiles, panels, chart texts, bars, fields and labels)", out.cases, "main")}; `
    + `${tally("Threat IPs External scope", out.external_cases, "external")}; ${tally("threat intel (raw logs)", out.intel_cases, "intel")}; ${tally("a run with no flagged session", out.noflag_cases, "noflag")} `
    + `(fortiprint.js ${out.fortiprint_js_sha256.slice(0, 8)}${ONLY.length < STEPS.length ? `; only ${ONLY.join(", ")}` : ""})`);
  process.exit(out.error ? 2 : out.pass ? 0 : 1);
}

module.exports = { patchBundle, stored, seedHistory, DAYS_TABLES, DAYS_CHARTS, histograms, timeline, tableAt, anomaliesTable, PATTERN_TABLES, CAMPAIGN_TABLES, CAMPAIGN_CHARTS, THREAT_TABLES, THREAT_CHARTS, threatTiles, panelBox, chartTexts, spinWidth, settingsFields, graphLabels, judge, measureAll, prepare, serve, demoSessions,
  EXTERNAL_COLUMNS, externalScope, measureExternal, inboundSessions, HIST, MIN_BAR, prepareRaw, intelCells, measureIntel, plantedLog, INTEL_TYPED,
  tilesAt, overviewTiles, OVERVIEW_TILES, tablesShown, barSizes, BAR_CHARTS, openDestinations, prepareNoFlag, measureNoFlag, NOFLAG_SETTINGS, makeShot, settle, tab };
if (require.main === module) main();
