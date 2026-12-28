// ECharts (tree-shaken) wrapper + chart builders. Colours come from the CSS
// custom properties on .fp-root so light/dark mode swap in one place.
import { useEffect, useRef, useState } from "preact/hooks";
import * as echarts from "echarts/core";
import { BarChart, ScatterChart, HeatmapChart, LineChart } from "echarts/charts";
import {
  GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, MarkAreaComponent, DataZoomComponent,
  BrushComponent, VisualMapComponent,
} from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { fmtTime, fmtScore, fmtNum } from "./format.js";
import { timelineThresholdKeys } from "./triage.js";

// No ToolboxComponent: it always registers saveAsImage and dataView, whose fallbacks use an
// iframe, window.open and document.write. The brush is driven by the app's own buttons instead.
echarts.use([BarChart, ScatterChart, HeatmapChart, LineChart, GridComponent, TooltipComponent, LegendComponent,
  MarkLineComponent, MarkAreaComponent, DataZoomComponent, BrushComponent, VisualMapComponent, CanvasRenderer]);

export function themeVars() {
  const el = document.querySelector(".fp-root") || document.body;
  const cs = getComputedStyle(el);
  const v = (n) => cs.getPropertyValue(n).trim();
  return {
    dark: el.getAttribute("data-theme") === "dark",
    surface: v("--surface-1"), text: v("--text-primary"), text2: v("--text-secondary"), grid: v("--grid"), axis: v("--axis"),
    s1: v("--series-1"), s2: v("--series-2"), s3: v("--series-3"), base: v("--baseline-pt"),
    critical: v("--critical"), serious: v("--serious"), warning: v("--warning"), good: v("--good"),
    host: v("--host-node"), peerInt: v("--peer-int"), peerExt: v("--peer-ext"),
  };
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const BRUSH_TOOLS = [["rect", "Box select"], ["polygon", "Lasso"]];

export function Chart({ option, height = 280, onClick, onBrush, label, brushTools = false }) {
  const ref = useRef(null);
  const inst = useRef(null);
  const handlers = useRef({});
  handlers.current = { onClick, onBrush };
  const [tool, setTool] = useState(null); // active brush type, or null for pan/zoom
  const takeCursor = (type) => inst.current?.dispatchAction({ type: "takeGlobalCursor", key: "brush", brushOption: { brushType: type || false, brushMode: "single" } });
  useEffect(() => {
    const c = echarts.init(ref.current, null, { renderer: "canvas" });
    inst.current = c;
    c.on("click", (p) => handlers.current.onClick?.(p));
    c.on("brushSelected", (p) => handlers.current.onBrush?.(p));
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(ref.current);
    return () => { ro.disconnect(); c.dispose(); };
  }, []);
  useEffect(() => {
    if (!inst.current || !option) return;
    inst.current.setOption(option, true);
    if (tool) takeCursor(tool); // a full setOption drops the brush cursor
  }, [option]);
  const plot = <div ref={ref} style={{ height: `${height}px`, width: "100%" }} role="img" aria-label={label} />;
  if (!brushTools) return plot;
  const pick = (type) => { const next = tool === type ? null : type; takeCursor(next); setTool(next); };
  return (
    <div>
      <div class="fp-row" style={{ marginBottom: "6px" }} role="toolbar" aria-label="Selection tools">
        {BRUSH_TOOLS.map(([type, name]) => (
          <button key={type} type="button" class={`fp-btn sm${tool === type ? " primary" : ""}`} aria-pressed={tool === type} onClick={() => pick(type)}>{name}</button>
        ))}
        <button type="button" class="fp-btn sm" onClick={() => inst.current?.dispatchAction({ type: "brush", areas: [] })}>Clear selection</button>
        <span class="fp-small fp-muted">{tool ? "Drag on the plot to select; press the tool again to pan and zoom." : "Drag to pan, scroll to zoom."}</span>
      </div>
      {plot}
    </div>
  );
}

const axisCommon = (t) => ({
  axisLine: { lineStyle: { color: t.axis } }, axisTick: { lineStyle: { color: t.axis } },
  axisLabel: { color: t.text2, fontSize: 11 }, splitLine: { lineStyle: { color: t.grid, type: "solid" } },
  nameTextStyle: { color: t.text2, fontSize: 11 },
});
const tooltipBase = (t) => ({
  backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1, textStyle: { color: t.text, fontSize: 12 }, confine: true,
});

// A log axis starts its bars at 1, so a bin holding one session drew a bar of no height: the axis and the bars start half a
// session lower (min and startValue), so such a bar reaches from the axis to the 1 line. That start is the only tick below
// 1, and it has no label: the ticks name real counts only. An empty bin stays null, drawn as nothing.
export const LOG_AXIS_MIN = 0.5;
const countText = (n, noun) => `${n} ${n === 1 ? noun.replace(/s$/, "") : noun}`;

/** Pre-binned similarity histogram with OUTLIER / CLUSTER threshold rules (and the cap-boundary OUTLIER one when given as a number). */
export function histogramOption({ hist, thresholds, xName = "Nearest-neighbour cosine similarity", yName = "sessions", logY = false, color }) {
  const t = themeVars();
  const w = (hist.hi - hist.lo) / Math.max(1, hist.counts.length);
  const data = hist.counts.map((c, i) => [hist.lo + (i + 0.5) * w, c, hist.lo + i * w, hist.lo + (i + 1) * w]);
  const yLog = { type: "log", logBase: 10, min: LOG_AXIS_MIN, startValue: LOG_AXIS_MIN, axisLabel: { ...axisCommon(t).axisLabel, formatter: (v) => (v >= 1 ? fmtNum(v) : "") } };
  const lines = [];
  if (thresholds?.outlier !== undefined) lines.push({ name: `OUTLIER < ${thresholds.outlier}`, xAxis: thresholds.outlier });
  if (typeof thresholds?.cap_outlier === "number") {
    lines.push({ name: `cap-boundary < ${thresholds.cap_outlier}`, xAxis: thresholds.cap_outlier, lineStyle: { type: "dashed" }, label: { position: "insideStartTop" } });
  }
  if (thresholds?.cluster !== undefined) lines.push({ name: `CLUSTER ≥ ${thresholds.cluster}`, xAxis: thresholds.cluster });
  return {
    animation: false,
    grid: { left: 48, right: 16, top: 28, bottom: 40 },
    tooltip: { ...tooltipBase(t), trigger: "item",
      formatter: (p) => `<b>${esc(countText(p.value[1], yName))}</b><br/><span style="color:${t.text2}">similarity ${p.value[2].toFixed(3)}–${p.value[3].toFixed(3)}</span>` },
    xAxis: { type: "value", min: hist.lo, max: hist.hi, name: xName, nameLocation: "middle", nameGap: 26, ...axisCommon(t), splitLine: { show: false } },
    yAxis: { name: yName, ...axisCommon(t), ...(logY ? yLog : { type: "value", minInterval: 1 }) },
    series: [{
      type: "bar", barWidth: "88%", data: data.map((d) => (logY && d[1] === 0 ? [d[0], null, d[2], d[3]] : d)),
      itemStyle: { color: color || t.s1, borderRadius: [3, 3, 0, 0] },
      markLine: lines.length ? { symbol: "none", silent: true, lineStyle: { color: t.text2, type: "solid", width: 1 },
        label: { color: t.text2, formatter: "{b}", fontSize: 11, position: "insideEndTop" }, data: lines } : undefined,
    }],
  };
}

const TYPE_STYLE = (t) => ({
  normal: { name: "Normal", color: t.s1, symbol: "circle", size: 6 },
  OUTLIER: { name: "OUTLIER", color: t.s2, symbol: "diamond", size: 11 },
  CLUSTER: { name: "CLUSTER", color: t.s3, symbol: "triangle", size: 11 },
});
export const kindOf = (types) => (types?.includes("CLUSTER") ? "CLUSTER" : types?.includes("OUTLIER") ? "OUTLIER" : "normal");

/** Sessions over time vs similarity to the baseline, with the OUTLIER threshold (and the cap-boundary one when given as a number). */
export function timelineOption({ results, thresholds }) {
  const t = themeVars();
  const st = TYPE_STYLE(t);
  const series = ["normal", "OUTLIER", "CLUSTER"].map((k) => ({
    name: st[k].name, type: "scatter", symbol: st[k].symbol, symbolSize: st[k].size,
    itemStyle: { color: st[k].color, borderColor: t.surface, borderWidth: 1.5 },
    data: results.filter((r) => kindOf(r.types) === k).map((r) => ({ value: [r.start * 1000, r.nn_score], session_id: r.session_id, entity: r.entity, types: r.types })),
    // the lines without labels: a label in the plot covered the sessions beside it; the page names them in a key under the
    // chart (overview.jsx, timelineThresholdKeys), where nothing is drawn
    markLine: k === "normal" && thresholds ? { symbol: "none", silent: true, lineStyle: { color: t.text2, width: 1, type: "solid" }, label: { show: false },
      data: timelineThresholdKeys(thresholds).map((key) => ({ name: key.name, yAxis: key.value, ...(key.dashed ? { lineStyle: { type: "dashed" } } : {}) })) } : undefined,
  }));
  return {
    animation: false,
    legend: { top: 0, right: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10 },
    grid: { left: 48, right: 16, top: 30, bottom: 56 },
    tooltip: { ...tooltipBase(t), trigger: "item",
      formatter: (p) => `<b>${fmtScore(p.value[1])}</b> similarity<br/>${esc(p.data.entity)}<br/><span style="color:${t.text2}">${esc(p.data.session_id)}<br/>${esc((p.data.types || []).join(", ") || "normal")}</span>` },
    xAxis: { type: "time", ...axisCommon(t), splitLine: { show: false } },
    yAxis: { type: "value", name: "NN similarity", max: 1, ...axisCommon(t) },
    dataZoom: [{ type: "inside" }, { type: "slider", height: 18, bottom: 8, borderColor: t.grid, textStyle: { color: t.text2 } }],
    series,
  };
}

/** Horizontal ranked bars (one series, one colour). */
export function rankedBarsOption({ items, valueName = "count", color }) {
  const t = themeVars();
  const rows = [...items].reverse();
  return {
    animation: false,
    grid: { left: 8, right: 40, top: 8, bottom: 24, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => `<b>${esc(p.value)}</b> ${valueName}<br/>${esc(p.name)}` },
    xAxis: { type: "value", minInterval: 1, ...axisCommon(t) },
    yAxis: { type: "category", data: rows.map((r) => r.label), ...axisCommon(t), axisTick: { show: false } },
    series: [{ type: "bar", data: rows.map((r) => ({ value: r.value, name: r.label, id: r.id })), barMaxWidth: 16,
      itemStyle: { color: color || t.s1, borderRadius: [0, 4, 4, 0] },
      label: { show: true, position: "right", color: t.text2, fontSize: 11 } }],
  };
}

/** Host (x) x signal (y) heatmap, sequential single hue; dark mode runs dark -> light. */
export function heatmapOption({ hosts, kinds, cells }) {
  const t = themeVars();
  let max = 1;
  for (const c of cells) if (c[2] > max) max = c[2];
  const ramp = ["#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"];
  return {
    animation: false,
    grid: { left: 8, right: 16, top: 8, bottom: 44, containLabel: true },
    tooltip: { ...tooltipBase(t), formatter: (p) => `<b>${esc(p.value[2])}</b> session${p.value[2] === 1 ? "" : "s"}<br/>${esc(hosts[p.value[0]])} · ${esc(kinds[p.value[1]])}` },
    xAxis: { type: "category", data: hosts, ...axisCommon(t), axisLabel: { color: t.text2, rotate: hosts.length > 6 ? 30 : 0, fontSize: 11 }, splitArea: { show: false } },
    yAxis: { type: "category", data: kinds, inverse: true, ...axisCommon(t) },
    visualMap: { min: 0, max, calculable: false, orient: "horizontal", right: 16, bottom: 0, itemHeight: 100, itemWidth: 10,
      text: [String(max), "0"], inRange: { color: t.dark ? [...ramp].reverse() : ramp }, textStyle: { color: t.text2, fontSize: 11 } },
    series: [{ type: "heatmap", data: cells, itemStyle: { borderColor: t.surface, borderWidth: 2, borderRadius: 3 } }],
  };
}

/** Embedding map scatter: baseline (context) + live by type; large mode + brush. */
export function mapOption({ points, method }) {
  const t = themeVars();
  const st = TYPE_STYLE(t);
  const groups = { baseline: [], normal: [], OUTLIER: [], CLUSTER: [] };
  points.forEach((p, i) => groups[p.kind === "baseline" ? "baseline" : kindOf(p.types)].push([p.x, p.y, i]));
  const mk = (key, name, color, symbol, size) => ({
    name, type: "scatter", symbol, symbolSize: size, large: groups[key].length > 4000, largeThreshold: 4000,
    itemStyle: { color, borderColor: key === "baseline" ? undefined : t.surface, borderWidth: key === "baseline" ? 0 : 1, opacity: key === "baseline" ? 0.65 : 1 },
    data: groups[key], emphasis: { scale: 1.6 },
  });
  return {
    animation: false,
    legend: { top: 0, right: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10 },
    grid: { left: 52, right: 16, top: 30, bottom: 44 },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => {
      const pt = points[p.value[2]];
      return `${esc(pt.entity)}<br/><span style="color:${t.text2}">${esc(pt.session_id)}<br/>${esc(pt.kind)}${pt.types?.length ? ` · ${esc(pt.types.join(", "))}` : ""}${pt.nn_score !== null ? ` · NN ${fmtScore(pt.nn_score)}` : ""}</span>`;
    } },
    brush: { xAxisIndex: 0, yAxisIndex: 0, throttleType: "debounce", throttleDelay: 300, brushStyle: { borderColor: t.s1, color: "rgba(37,125,224,0.08)" } },
    dataZoom: [{ type: "inside", xAxisIndex: 0 }, { type: "inside", yAxisIndex: 0 }],
    xAxis: { type: "value", scale: true, name: method === "umap" ? "UMAP 1" : "PC 1", nameLocation: "middle", nameGap: 22, ...axisCommon(t), axisLine: { onZero: false, lineStyle: { color: t.axis } }, splitLine: { show: false } },
    yAxis: { type: "value", scale: true, name: method === "umap" ? "UMAP 2" : "PC 2", nameLocation: "middle", nameGap: 30, ...axisCommon(t), axisLine: { onZero: false, lineStyle: { color: t.axis } }, splitLine: { show: false } },
    series: [
      mk("baseline", "Baseline", t.base, "circle", 4),
      mk("normal", st.normal.name, st.normal.color, "circle", 6),
      mk("OUTLIER", st.OUTLIER.name, st.OUTLIER.color, "diamond", 12),
      mk("CLUSTER", st.CLUSTER.name, st.CLUSTER.color, "triangle", 12),
    ],
  };
}

export function simpleBarsOption({ hist, xName, yName = "count", logX = false }) {
  const t = themeVars();
  const w = (hist.hi - hist.lo) / Math.max(1, hist.counts.length);
  const label = (x) => (logX ? `${Math.round(10 ** x)}` : x.toFixed(0));
  return {
    animation: false,
    grid: { left: 44, right: 12, top: 16, bottom: 40 },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => `<b>${esc(p.value[1])}</b> ${yName}<br/><span style="color:${t.text2}">${xName} ${label(p.value[2])}–${label(p.value[3])}</span>` },
    xAxis: { type: "value", min: hist.lo, max: hist.hi, name: xName, nameLocation: "middle", nameGap: 26, ...axisCommon(t), splitLine: { show: false },
             axisLabel: { color: t.text2, fontSize: 11, formatter: (v) => label(v) } },
    yAxis: { type: "value", minInterval: 1, ...axisCommon(t) },
    series: [{ type: "bar", barWidth: "88%", data: hist.counts.map((c, i) => [hist.lo + (i + 0.5) * w, c, hist.lo + i * w, hist.lo + (i + 1) * w]),
               itemStyle: { color: t.s1, borderRadius: [3, 3, 0, 0] } }],
  };
}

// ---- Threat IPs (spec 2.2, 3.12; WP3b): the activity charts ----
const utcLabel = (ms, unit) => new Date(ms).toISOString().slice(unit >= 86400 ? 0 : 5, unit >= 86400 ? 10 : 16).replace("T", " ");
/**
 * A value axis whose name stays inside the chart: ECharts centres a name over its axis line and containLabel leaves names
 * out, so a name wider than the space beside the axis was cut at the canvas edge ("likely or suspect"). The left axis's
 * name starts at its line and the right one's ends at it, both over the plot, in a band of their own under the legend
 * (TOP_BAND: the legend's line, then the names' line; the legend scrolls rather than wrap onto the names).
 */
const TOP_BAND = 50;
/** The shortest bar a count above 0 draws in the activity charts (px; the layout check's minimum bar rule). */
export const MIN_BAR_PX = 2;
const bandLegend = (t) => ({ type: "scroll", top: 0, textStyle: { color: t.text2, fontSize: 11 }, itemWidth: 14, itemHeight: 10, pageTextStyle: { color: t.text2 },
  pageIconColor: t.text2, pageIconInactiveColor: t.grid });
const valueAxis = (t, name, side = "left", more = {}) => ({ type: "value", name, minInterval: 1, ...axisCommon(t),
  nameTextStyle: { ...axisCommon(t).nameTextStyle, align: side }, ...(side === "right" ? { position: "right", splitLine: { show: false } } : {}), ...more });
/**
 * Threat IPs' activity charts (ECharts option) from threatSummary's series ({unit, buckets: [{t, sources, likely_suspected,
 * flows, blocked}]}) and change: kind "sources" draws active source IPs (bars) and likely or suspected source IPs (a line on
 * its own right axis); kind "flows" analysed flows and blocked flows by session start (bars). When the change is shown, the
 * two compared halves are shaded and named ("first half", "second half"). Bars sit in the middle of their bucket on a time
 * axis, so a shaded half covers its buckets whole.
 */
export function threatActivityOption({ series, change = null, kind = "sources" }) {
  const t = themeVars();
  const unit = series?.unit || 3600, buckets = series?.buckets || [];
  const at = (b) => (b.t + unit / 2) * 1000;
  const halves = change?.shown ? [["first half", change.a], ["second half", change.b]] : [];
  const area = halves.length ? { silent: true, itemStyle: { color: t.grid, opacity: 0.55 },
    label: { color: t.text2, fontSize: 11, position: "insideTop" },
    data: halves.map(([name, [s, e]]) => [{ name, xAxis: s * 1000 }, { xAxis: e * 1000 }]) } : undefined;
  const bars = kind === "sources"
    ? [{ name: "Active source IPs", key: "sources", color: t.s1 }]
    : [{ name: "Analysed flows", key: "flows", color: t.s1 }, { name: "Blocked flows", key: "blocked", color: t.serious }];
  // an empty bucket draws no bar (null) and every other bar is at least MIN_BAR_PX tall (WP11 layout check: an hour's 51
  // flows beside one of 7,000 drew 1.3 px)
  const out = bars.map((b, i) => ({
    name: b.name, type: "bar", barMaxWidth: 18, barGap: "10%", barMinHeight: MIN_BAR_PX, itemStyle: { color: b.color, borderRadius: [2, 2, 0, 0] },
    data: buckets.map((x) => [at(x), x[b.key] || null]), ...(i === 0 && area ? { markArea: area } : {}),
  }));
  if (kind === "sources") {
    out.push({ name: "Likely or suspected source IPs", type: "line", yAxisIndex: 1, symbol: "circle", symbolSize: 5, showSymbol: buckets.length <= 60,
      lineStyle: { color: t.critical, width: 2 }, itemStyle: { color: t.critical }, data: buckets.map((x) => [at(x), x.likely_suspected]) });
  }
  const yName = kind === "sources" ? "source IPs" : "flows";
  return {
    animation: false,
    legend: bandLegend(t),
    grid: { left: 8, right: 16, top: TOP_BAND, bottom: 8, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "axis", axisPointer: { type: "shadow" },
      formatter: (ps) => {
        const list = Array.isArray(ps) ? ps : [ps];
        const head = list.length ? `${esc(utcLabel(list[0].value[0] - (unit / 2) * 1000, unit))} UTC` : "";
        return `${head}${list.map((p) => `<br/>${p.marker}${esc(p.seriesName)}: <b>${esc(fmtNum(Number(p.value[1]) || 0))}</b>`).join("")}`;
      } },
    xAxis: { type: "time", ...axisCommon(t), splitLine: { show: false },
             axisLabel: { ...axisCommon(t).axisLabel, hideOverlap: true, formatter: (v) => utcLabel(v, unit) } },
    yAxis: [valueAxis(t, yName), ...(kind === "sources" ? [valueAxis(t, "likely or suspected", "right")] : [])],
    series: out,
  };
}

/**
 * One source IP's activity (Threat IPs panel, spec 3.12 panel buckets; ECharts option): sessions started and flows by bucket
 * (bars), and markers at "first flagged" and "first listed contact" (vertical lines, named in the legend line under the
 * chart by the view).
 */
export function sourceActivityOption({ activity, firstFlagged = null, firstListed = null }) {
  const t = themeVars();
  const step = activity?.step || 3600, buckets = activity?.buckets || [];
  const at = (b) => (b.t + step / 2) * 1000;
  const marks = [];
  // neutral lines, solid and dashed, as the view's key under the chart draws them (.fp-chart-key .sw.line, .dashed)
  if (Number.isFinite(firstFlagged)) marks.push({ name: "first flagged", xAxis: firstFlagged * 1000, lineStyle: { color: t.text2, width: 1.5, type: "solid" } });
  if (Number.isFinite(firstListed)) marks.push({ name: "first listed contact", xAxis: firstListed * 1000, lineStyle: { color: t.text2, width: 1.5, type: "dashed" } });
  return {
    animation: false,
    legend: bandLegend(t),
    grid: { left: 8, right: 12, top: TOP_BAND, bottom: 8, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "axis", axisPointer: { type: "shadow" },
      formatter: (ps) => {
        const list = Array.isArray(ps) ? ps : [ps];
        const head = list.length ? `${esc(utcLabel(list[0].value[0] - (step / 2) * 1000, step))} UTC` : "";
        return `${head}${list.map((p) => `<br/>${p.marker}${esc(p.seriesName)}: <b>${esc(fmtNum(Number(p.value[1]) || 0))}</b>`).join("")}`;
      } },
    xAxis: { type: "time", ...axisCommon(t), splitLine: { show: false },
             axisLabel: { ...axisCommon(t).axisLabel, hideOverlap: true, formatter: (v) => utcLabel(v, step) } },
    yAxis: [valueAxis(t, "sessions"), valueAxis(t, "flows", "right")],
    series: [
      // (as threatActivityOption: an empty bucket draws no bar, every other bar is at least MIN_BAR_PX tall)
      { name: "Sessions started", type: "bar", barMaxWidth: 14, barMinHeight: MIN_BAR_PX, itemStyle: { color: t.s1 }, data: buckets.map((b) => [at(b), b.started || null]),
        markLine: marks.length ? { symbol: "none", silent: true, label: { show: false }, data: marks } : undefined },
      { name: "Flagged sessions active", type: "bar", barMaxWidth: 14, barMinHeight: MIN_BAR_PX, itemStyle: { color: t.critical }, data: buckets.map((b) => [at(b), b.flagged || null]) },
      { name: "Flows", type: "line", yAxisIndex: 1, symbol: "circle", symbolSize: 4, showSymbol: buckets.length <= 60, lineStyle: { color: t.s2, width: 1.5 },
        itemStyle: { color: t.s2 }, data: buckets.map((b) => [at(b), b.flows]) },
    ],
  };
}

// ---- Campaigns (spec 2.4; WP4): the timeline ----
/**
 * The words of a timeline cell's state (the tooltip, the Table view, the aria label). A lane counts its campaign's
 * sessions only: "analysed" means its source IPs had analysed sessions in the bucket, none of them in this campaign (one
 * may be flagged and in no campaign, or in another one).
 */
export const CELL_WORDS = { flagged: "flagged", analysed: "analysed, none in this campaign", none: "no analysed session" };
/**
 * The ink of a flagged cell's count on its fill (--serious, the same in both themes): dark in both themes (the light
 * theme's text colour, the dark theme's surface), as white on it is 2.46:1, under WCAG AA's 4.5:1 for 11 px text.
 */
export const flaggedInk = (t) => (t.dark ? t.surface : t.text);
/** The hatching of a "–" cell (no session of the lane's source IPs analysed in the bucket). */
export const NONE_DECAL = { symbol: "rect", symbolSize: 1, dashArrayX: [1, 0], dashArrayY: [2, 3], rotation: -Math.PI / 4 };
/**
 * The campaigns' timeline (ECharts option): x = the run's time buckets (hours, or UTC days for a longer run), y = the lanes
 * (campaigns, or a campaign's source IPs) as given, a cell per bucket and lane in one of three states that differ by more
 * than colour: flagged (filled, its count as label in dark ink, flaggedInk), analysed, none in this campaign (outlined, no
 * fill, label "0") and "–" (no analysed session of the lane's source IPs: a dash label and a hatched decal). A series per
 * state, so the legend names them. lanes: [{label, cells: [{t, state, n}]}]; buckets: bucket starts (seconds); unit: their
 * length; t: themeVars().
 */
export function campaignTimelineOption({ lanes, buckets, unit, t }) {
  const xs = buckets.map((b) => utcLabel(b * 1000, unit));
  const ys = lanes.map((l) => l.label);
  const data = { flagged: [], analysed: [], none: [] };
  lanes.forEach((l, y) => l.cells.forEach((c, x) => data[c.state]?.push({ value: [x, y, c.n ?? 0], state: c.state })));
  const cell = (name, state, itemStyle, label) => ({
    name, type: "heatmap", data: data[state], itemStyle, label: { show: true, fontSize: 11, ...label },
    emphasis: { itemStyle: { borderColor: t.text, borderWidth: 2 } },
  });
  return {
    animation: false,
    legend: { top: 0, textStyle: { color: t.text2, fontSize: 11 }, itemWidth: 14, itemHeight: 10 },
    grid: { left: 8, right: 16, top: 30, bottom: 8, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => {
      const [x, y, n] = p.value;
      const st = p.data?.state;
      return `${esc(ys[y])}<br/><span style="color:${t.text2}">${esc(xs[x])} UTC</span><br/>${st === "flagged" ? `<b>${esc(n)}</b> flagged session${n === 1 ? "" : "s"}` : esc(CELL_WORDS[st] || "")}`;
    } },
    xAxis: { type: "category", data: xs, ...axisCommon(t), axisLabel: { color: t.text2, fontSize: 11, rotate: xs.length > 12 ? 30 : 0 }, splitArea: { show: false } },
    yAxis: { type: "category", data: ys, inverse: true, ...axisCommon(t), axisLabel: { color: t.text2, fontSize: 11 } },
    // a heatmap is drawn with a visualMap (ECharts asks for one outside production builds): a hidden one that maps every
    // cell to full opacity, so each state keeps its own style
    visualMap: { show: false, type: "continuous", min: 0, max: 1, dimension: 2, seriesIndex: [0, 1, 2], inRange: { opacity: 1 }, outOfRange: { opacity: 1 } },
    series: [
      cell(CELL_WORDS.flagged, "flagged", { color: t.serious, borderColor: t.surface, borderWidth: 2, borderRadius: 3 },
           { color: flaggedInk(t), fontWeight: "bold", formatter: (p) => String(p.value[2]) }),
      cell(CELL_WORDS.analysed, "analysed", { color: t.surface, borderColor: t.text2, borderWidth: 1, borderRadius: 3 },
           { color: t.text2, formatter: () => "0" }),
      cell(CELL_WORDS.none, "none", { color: t.surface, borderColor: t.grid, borderWidth: 1, borderRadius: 3, decal: { ...NONE_DECAL, color: t.grid } },
           { color: t.text2, formatter: () => "–" }),
    ],
  };
}
