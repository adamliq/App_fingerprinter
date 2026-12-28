// Host -> session -> peer network graph (sigma.js 4 / WebGL2). Layout is
// computed in the engine worker; this view only renders and handles input.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import Graph from "graphology";
import Sigma from "sigma";
import { sdfCircle, sdfDiamond, sdfTriangle, sdfSquare } from "sigma/rendering";
import { Ctx } from "../app.jsx";
import { Card, Empty, Seg, TypeBadges, useViewOp } from "../components.jsx";
import { themeVars, kindOf } from "../charts.jsx";
import { fmtNum, fmtScore, fmtBytes, download } from "../format.js";
import { sigLabel } from "../triage.js";
import { waitingText } from "../busy.js";
import { placeLabels, LABEL_SIDES } from "../graphlabels.js";
import { GRAPH_FILTER_DEFAULT, applyGraphFilter, isFiltering, filterSummary } from "../graphfilter.js";
import { EXPORT_WIDTHS, EXPORT_DEFAULT_WIDTH, renderGraphPng, gpuMaxSide, exportFileName, graphCaption } from "../graphexport.js";

const SHAPE = { normal: "circle", OUTLIER: "diamond", CLUSTER: "triangle" };
const LABEL_PAD = 2; // px of a label's background around its text

function toGraphology(data, t) {
  const g = new Graph({ type: "undirected", multi: false });
  const seriesColor = { normal: t.s1, OUTLIER: t.s2, CLUSTER: t.s3 };
  for (const n of data.nodes) {
    const [x, y] = data.pos[n.key] || [0, 0];
    let attrs;
    if (n.kind === "host") {
      attrs = { size: n.anomalous ? 8 : 7, color: t.host, shape: "square", label: n.label, forceLabel: true, z: 3 };
    } else if (n.kind === "session") {
      const k = kindOf(n.types);
      attrs = { size: k === "normal" ? 4 : 7, color: seriesColor[k], shape: SHAPE[k], label: k === "normal" ? n.label : `${k} ${n.label}`, forceLabel: k !== "normal", z: k === "normal" ? 1 : 4 };
    } else {
      attrs = { size: Math.min(6, 2 + Math.log2(1 + n.fanIn)), color: n.internal ? t.peerInt : t.peerExt, shape: "circle", label: n.label, forceLabel: false, z: 0 };
    }
    g.addNode(n.key, { ...attrs, x, y, data: n });
  }
  const edgeColor = { owns: t.axis, flow: t.grid, similar: t.s3 };
  data.edges.forEach((e, idx) => {
    if (!g.hasNode(e.source) || !g.hasNode(e.target) || g.hasEdge(e.source, e.target)) return;
    const size = e.kind === "similar" ? 1.6 : e.kind === "owns" ? 0.8 : Math.min(3, 0.4 + (e.weight || 1) * 0.5);
    // idx: the edge's place in data.edges, which the filter's result names (graphfilter.js)
    g.addEdge(e.source, e.target, { size, color: edgeColor[e.kind], kind: e.kind, data: e, idx });
  });
  return g;
}

/** The renderer's options, for the graph on screen and for the one that draws a saved image (graphexport.js). */
function sigmaOptions(t, g) {
  return {
    primitives: { nodes: { shapes: [sdfCircle(), sdfSquare(), sdfDiamond(), sdfTriangle()] } },
    styles: {
      nodes: {
        x: { attribute: "x" }, y: { attribute: "y" },
        shape: { attribute: "shape", defaultValue: "circle" },
        size: (a, st) => (st.isHovered ? a.size * 1.35 : a.size),
        color: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.grid : a.color),
        zIndex: { attribute: "z", defaultValue: 0 },
        label: { attribute: "label" },
        labelColor: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.text2 : t.text),
        labelSize: 11,
        // the side each always-shown label takes (placeOwnLabels below). A label's text is drawn over the nodes, in its
        // node's layer, and its background under them: a backdrop around the label alone (backdropArea "label"), which
        // sigma.js draws in the node's layer before that layer's nodes. So an edge under a label does not run through its
        // text, no node is hidden by a label's background, and no node is drawn over a label's text. The node pointed at
        // has its backdrop around it and its label; it and the nodes pinned with it are drawn over everything (topNodes).
        labelPosition: { attribute: "labelPos", defaultValue: "right" },
        labelDepth: (a, st) => (st.isHovered || st.isHighlighted ? "topNodes" : "nodes"),
        labelVisibility: (a, st, gs) => (st.isHovered || st.isHighlighted ? "visible" : gs.hasHighlighted ? "hidden" : a.forceLabel ? "visible" : "auto"),
        // a backdrop only for the labels shown: those always shown, and the node pointed at or pinned (sigma.js draws an
        // "auto" label only on a node of 7 px or more, labelRenderedSizeThreshold, and the others are smaller: normal
        // sessions 4 px, peers at most 6)
        backdropVisibility: (a, st, gs) => (st.isHovered || st.isHighlighted || (a.forceLabel && !gs.hasHighlighted) ? "visible" : "hidden"),
        backdropArea: (a, st) => (st.isHovered ? "both" : "label"),
        backdropLabelPadding: LABEL_PAD,
        backdropColor: t.surface,
        visibility: (a, st) => (st.isHidden ? "hidden" : "visible"),
        depth: (a, st) => (st.isHovered || st.isHighlighted ? "topNodes" : "nodes"),
        cursor: "pointer",
      },
      edges: {
        size: { attribute: "size", defaultValue: 1 },
        color: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.grid : a.color),
        opacity: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? 0.25 : a.kind === "flow" ? 0.8 : 1),
        // hidden by the filter (graphfilter.js), as nodes are
        visibility: (a, st) => (st.isHidden ? "hidden" : "visible"),
        depth: (a, st) => (st.isHighlighted ? "topEdges" : "edges"),
      },
    },
    settings: { gestureTarget: "graph", itemSizesReference: "screen", labelRenderedSizeThreshold: 7, labelDensity: 0.6, hideEdgesOnMove: g.size > 8000, zIndex: true, stagePadding: 24 },
  };
}

function NodeInfo({ graph, node, onOpen, onHost, onClose }) {
  if (!node || !graph.hasNode(node)) return null;
  const a = graph.getNodeAttributes(node).data;
  const links = graph.edges(node).map((e) => ({ e: graph.getEdgeAttributes(e), other: graph.opposite(node, e) }))
    .filter((x) => x.e.kind !== "owns" || a.kind !== "session")
    .sort((x, y) => (y.e.data.flows || 0) - (x.e.data.flows || 0)).slice(0, 25);
  return (
    <div class="fp-graph-info" role="dialog" aria-label="Node details">
      <div class="fp-card-head"><b class="fp-mono">{a.kind === "session" ? a.session_id : a.label}</b><button class="fp-iconbtn" type="button" onClick={onClose} aria-label="Close">✕</button></div>
      <dl class="fp-kv" style={{ marginTop: "6px" }}>
        <dt>Kind</dt><dd>{a.kind === "peer" ? `peer (${a.internal ? "internal" : "external"})` : a.kind === "host" ? "source IP" : a.kind}</dd>
        {a.kind === "host" && <><dt>Sessions shown</dt><dd>{a.sessions}</dd><dt>Anomalous</dt><dd>{a.anomalous ? "yes" : "no"}</dd></>}
        {a.kind === "session" && <>
          <dt>Source IP</dt><dd>{a.entity}</dd>
          <dt>Result</dt><dd><TypeBadges types={a.types} /></dd>
          <dt>NN similarity</dt><dd>{fmtScore(a.nn_score)}</dd>
          <dt>Flows</dt><dd>{fmtNum(a.flows)}</dd>
          {a.cluster && <><dt>Cluster</dt><dd>{a.cluster}</dd></>}
          {a.signals?.length > 0 && <><dt>Signals</dt><dd>{a.signals.filter((s) => s !== "new_host").map(sigLabel).join(", ") || "–"}</dd></>}
        </>}
        {a.listed && <><dt>Threat intel</dt><dd>Listed: {a.listed_by || "listed by threat intel"}</dd></>}
        {a.kind === "peer" && <>
          <dt>Sessions here</dt><dd>{a.fanIn}</dd>
          <dt>Baseline sources</dt><dd>{a.popularity === null || a.popularity === undefined ? "–" : `${a.popularity} source IP${a.popularity === 1 ? "" : "s"} talked to it in the baseline`}</dd>
        </>}
      </dl>
      <div class="fp-row" style={{ margin: "8px 0" }}>
        {a.kind === "session" && <button class="fp-btn sm primary" type="button" onClick={() => onOpen(a.session_id)}>Open session</button>}
        {a.kind === "host" && <button class="fp-btn sm" type="button" onClick={() => onHost(a.entity)}>Only this source IP</button>}
        {a.kind === "session" && <button class="fp-btn sm" type="button" onClick={() => onHost(a.entity)}>Only this source IP</button>}
      </div>
      {links.length > 0 && <>
        <div class="fp-small" style={{ fontWeight: 600 }}>Connections ({graph.degree(node)})</div>
        {/* addresses, session ids, counts and sizes never break inside: the cells wrap only between whole values, and a
            row still too wide (a long IPv6 address) scrolls sideways inside the box */}
        <div class="fp-graph-links">
          <table class="fp-table">
            <tbody>{links.map(({ e, other }) => {
              const o = graph.getNodeAttributes(other).data;
              return (
                <tr key={other}>
                  <td class="fp-mono nowrap">{o.kind === "session" ? o.session_id : o.label}</td>
                  <td class="num">{e.kind === "flow" ? <><span class="fp-nw">{fmtNum(e.data.flows)} flows</span>{e.data.blocked ? <>, <span class="fp-nw">{fmtNum(e.data.blocked)} blocked</span></> : ""}</> : e.kind === "similar" ? "similar" : ""}</td>
                  <td class="fp-small fp-muted">{e.kind === "flow" ? <>{e.data.services.slice(0, 3).map((sv) => <span key={sv}><span class="fp-nw">{sv}</span> </span>)}· <span class="fp-nw">{fmtBytes(e.data.bytes)}</span></> : ""}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      </>}
    </div>
  );
}

// a group of the filter row's controls, kept on one line
const GROUP = { display: "inline-flex", gap: "8px", alignItems: "center", whiteSpace: "nowrap" };

export function GraphView() {
  const { run, runOp, busyNow, idle, focus, setFocus, openSession, toast, setTab, theme } = useContext(Ctx);
  // a source IP (a string), or a list of them from another view ({entities, more, from}: spec 2.9's scope "entities")
  const listOf = (g) => (g && typeof g === "object" && Array.isArray(g.entities) ? g : null);
  const [scope, setScope] = useState(listOf(focus.graphEntity) ? "entities" : focus.graphEntity ? "entity" : "anomalies");
  const [entity, setEntity] = useState(typeof focus.graphEntity === "string" ? focus.graphEntity : "");
  const [list, setList] = useState(listOf(focus.graphEntity));
  const [layout, setLayout] = useState("force");
  // as typed, each keystroke (onInput: a re-render while the field has the focus must not put the older value back)
  const [maxText, setMaxText] = useState("1500");
  const maxSessions = Number(maxText) || 1500;
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(null);
  const [search, setSearch] = useState("");
  const [glError, setGlError] = useState(null);
  const container = useRef(null);
  const sigma = useRef(null);
  const graphRef = useRef(null);
  const selectedRef = useRef(null);
  const highlightRef = useRef(null);
  // the filter (graphfilter.js): the two typed fields as typed, each keystroke (onInput), as the other number fields
  const [filter, setFilter] = useState(GRAPH_FILTER_DEFAULT);
  const setF = (k, v) => setFilter((f) => ({ ...f, [k]: v }));
  const shown = useMemo(() => (data ? applyGraphFilter(data, filter) : null), [data, filter]);
  const shownRef = useRef(null);
  shownRef.current = shown;
  const drawnRef = useRef(null);
  const replaceLabelsRef = useRef(null);
  const [imageWidth, setImageWidth] = useState(EXPORT_DEFAULT_WIDTH);
  const [saving, setSaving] = useState(false);

  const hosts = useMemo(() => {
    if (!run) return [];
    const m = new Map();
    for (const r of run.results) { const h = m.get(r.entity) || { entity: r.entity, anomalies: 0 }; if (r.types.length) h.anomalies++; m.set(r.entity, h); }
    return [...m.values()].sort((a, b) => b.anomalies - a.anomalies || (a.entity < b.entity ? -1 : 1));
  }, [run]);

  // the layout, by the engine: while another long operation runs (detection...), it waits for it (useViewOp), and the
  // view says so; it then lays out with the scope, source IP, layout and limit shown then, unless the run was cleared
  // meanwhile (Clear last run, Clear everything): the view then says there is none, and nothing is asked
  const layOut = async (opts) => {
    if (!run) return;
    const sc = opts.scope ?? scope, en = opts.entity ?? entity, ents = (opts.list ?? list)?.entities ?? null;
    const d = await runOp("graph", { scope: sc, entity: en, ...(sc === "entities" ? { entities: ents } : {}), layout: opts.layout ?? layout, maxSessions },
                          { refreshAfter: false, waits: true });
    setSelected(null);
    // the scope of the graph drawn (a saved image's caption and file name say it, not a scope picked since and not drawn)
    drawnRef.current = { scope: sc, entity: en, list: sc === "entities" ? (opts.list ?? list) : null };
    setData(d);
    if (d.dropped) toast(`Showing ${fmtNum(d.sessions)} sessions; ${fmtNum(d.dropped)} more were left out (raise the limit or narrow the scope)`, "warn");
  };
  const layoutOp = useViewOp(busyNow, idle, layOut);
  const draw = (opts = {}) => {
    const sc = opts.scope ?? scope, en = opts.entity ?? entity;
    if (sc === "entity" && !en) { toast("Pick a source IP first", "warn"); return; }
    layoutOp.ask(opts);
  };

  // follow "show source IP in graph" requests from other views
  useEffect(() => {
    if (!run) return;
    const asked = listOf(focus.graphEntity);
    if (asked) { setScope("entities"); setList(asked); draw({ scope: "entities", list: asked }); setFocus((f) => ({ ...f, graphEntity: null })); }
    else if (focus.graphEntity) { setScope("entity"); setEntity(focus.graphEntity); draw({ scope: "entity", entity: focus.graphEntity }); setFocus((f) => ({ ...f, graphEntity: null })); }
    else if (!data) draw();
  }, [run?.at, focus.graphEntity]);

  // (re)build the sigma renderer whenever the data or the theme changes
  useEffect(() => {
    if (!data || !container.current) return;
    const t = themeVars();
    const g = toGraphology(data, t);
    graphRef.current = g;
    let s;
    try {
      s = new Sigma(g, container.current, sigmaOptions(t, g));
    } catch (e) {
      setGlError(e.message || String(e));
      return;
    }
    setGlError(null);
    sigma.current = s;
    // the always-shown labels' sides, for the view as drawn now: worked out again once the camera or the box has kept still
    // for 200 ms (zooming changes the room between nodes; labels keep their size)
    let placedFor = null, placeTimer = 0;
    const viewKey = () => { const c = s.getCamera().getState(), d = s.getDimensions(); return [c.x, c.y, c.ratio, c.angle, d.width, d.height].join(); };
    const placeOwnLabels = () => {
      placeTimer = 0;
      placedFor = viewKey();
      // sigma.js's measure of a label's box (not public; without it, labels stay right), with the backdrop's padding around
      // the text (it measures a labelBackground's: the same LABEL_PAD px on each side)
      const measure = s.labelRenderer?.nodeLabelBox?.bind(s.labelRenderer);
      if (!measure) return;
      const box = (d, r) => measure({ ...d, labelBackgroundColor: t.surface, labelBackgroundPadding: LABEL_PAD }, r);
      const pos = new Map(), nodes = [], labels = [];
      g.forEachNode((k, a) => {
        const d = s.getNodeDisplayData(k);
        if (!d || s.getNodeState(k)?.isHidden) return; // hidden by the filter: no room taken
        const p = s.framedGraphToViewport(d), r = s.scaleSize(d.size);
        pos.set(k, p);
        nodes.push({ key: k, x: p.x, y: p.y, r });
        if (a.forceLabel && d.label) {
          labels.push({ key: k, x: p.x, y: p.y, z: a.z, boxes: Object.fromEntries(LABEL_SIDES.map((side) => [side, box({ ...d, labelVisibility: "visible", labelPosition: side }, r)])) });
        }
      });
      const edges = g.filterEdges((e, a, src, dst) => pos.has(src) && pos.has(dst) && !s.getEdgeState(e)?.isHidden)
        .map((e) => { const [src, dst] = g.extremities(e); return { x1: pos.get(src).x, y1: pos.get(src).y, x2: pos.get(dst).x, y2: pos.get(dst).y }; });
      const { width, height } = s.getDimensions();
      // OUTLIER and CLUSTER sessions (z 4) first, then source IPs (z 3); a label out of sight keeps its side
      const sides = placeLabels({ labels, nodes, edges, width, height });
      for (const [k, side] of sides) if (g.getNodeAttribute(k, "labelPos") !== side) g.setNodeAttribute(k, "labelPos", side);
    };
    s.on("afterRender", () => {
      if (viewKey() === placedFor) return;
      clearTimeout(placeTimer);
      placeTimer = setTimeout(placeOwnLabels, 200);
    });
    placeTimer = setTimeout(placeOwnLabels, 0); // the first frame was drawn before the listener was added
    // after the filter changes what is shown: the labels take their sides again among what is left
    replaceLabelsRef.current = () => { clearTimeout(placeTimer); placeTimer = setTimeout(placeOwnLabels, 0); };
    // the listed-node ring (spec 2.9): an outer ring in --fp-intel around each address listed by threat intel with a usable
    // match, drawn on a canvas over the graph after each frame (sigma.js draws node shapes as fills only); no layout change
    const ringCanvas = g.someNode((k, a) => a.data?.listed) ? document.createElement("canvas") : null;
    if (ringCanvas) {
      ringCanvas.className = "fp-graph-rings";
      ringCanvas.setAttribute("aria-hidden", "true");
      // over sigma.js's canvases, under the node details box (z-index 2 there); clicks go to the graph
      Object.assign(ringCanvas.style, { position: "absolute", left: "0", top: "0", pointerEvents: "none", zIndex: "1" });
      container.current.appendChild(ringCanvas);
      const ringColor = getComputedStyle(container.current).getPropertyValue("--fp-intel").trim() || "#7b3fb5";
      const drawRings = () => {
        const { width, height } = s.getDimensions(), dpr = window.devicePixelRatio || 1;
        if (ringCanvas.width !== Math.round(width * dpr) || ringCanvas.height !== Math.round(height * dpr)) {
          ringCanvas.width = Math.round(width * dpr); ringCanvas.height = Math.round(height * dpr);
          ringCanvas.style.width = `${width}px`; ringCanvas.style.height = `${height}px`;
        }
        const ctx = ringCanvas.getContext("2d");
        if (!ctx) return;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, width, height);
        ctx.strokeStyle = ringColor;
        ctx.lineWidth = 2;
        g.forEachNode((k, a) => {
          if (!a.data?.listed) return;
          const d = s.getNodeDisplayData(k);
          if (!d || s.getNodeState(k)?.isHidden) return;
          const p = s.framedGraphToViewport(d), r = s.scaleSize(d.size) + 3;
          ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, 2 * Math.PI); ctx.stroke();
        });
      };
      s.on("afterRender", drawRings);
      drawRings();
    }
    const highlight = (node) => {
      s.setNodesState(g.nodes(), { isHighlighted: false });
      s.setEdgesState(g.edges(), { isHighlighted: false });
      if (node) {
        s.setNodesState([node, ...g.neighbors(node)], { isHighlighted: true });
        s.setEdgesState(g.edges(node), { isHighlighted: true });
      }
      s.setGraphState({ hasHighlighted: !!node });
    };
    s.on("enterNode", ({ node }) => { if (!selectedRef.current) highlight(node); });
    s.on("leaveNode", () => { if (!selectedRef.current) highlight(null); });
    s.on("clickNode", ({ node }) => { selectedRef.current = node; setSelected(node); highlight(node); });
    s.on("doubleClickNode", ({ node }) => { const d = g.getNodeAttribute(node, "data"); if (d.kind === "session") openSession(d.session_id); });
    s.on("clickStage", () => { selectedRef.current = null; setSelected(null); highlight(null); });
    highlightRef.current = highlight;
    applyStates(s);
    return () => { clearTimeout(placeTimer); s.kill(); ringCanvas?.remove(); sigma.current = null; replaceLabelsRef.current = null; };
  }, [data, theme]);

  // the filter's result as sigma.js states, on the graph on screen or the renderer of a saved image; the pinned node stays
  // pinned (and its neighbours highlighted) unless the filter hides it
  function applyStates(sig) {
    const g = graphRef.current, sh = shownRef.current;
    if (!g || !sig) return;
    const show = [], hide = [], showE = [], hideE = [];
    g.forEachNode((k) => (!sh || sh.nodes.has(k) ? show : hide).push(k));
    g.forEachEdge((e, a) => (!sh || sh.edges.has(a.idx) ? showE : hideE).push(e));
    sig.setNodesState(show, { isHidden: false });
    if (hide.length) sig.setNodesState(hide, { isHidden: true });
    sig.setEdgesState(showE, { isHidden: false });
    if (hideE.length) sig.setEdgesState(hideE, { isHidden: true });
    const pin = selectedRef.current;
    if (sig !== sigma.current && pin && g.hasNode(pin)) {
      sig.setNodesState([pin, ...g.neighbors(pin)], { isHighlighted: true });
      sig.setEdgesState(g.edges(pin), { isHighlighted: true });
      sig.setGraphState({ hasHighlighted: true });
    }
  }
  useEffect(() => {
    const s = sigma.current;
    if (!s || !shown) return;
    applyStates(s);
    // a pinned node the filter hides is let go
    if (selectedRef.current && !shown.nodes.has(selectedRef.current)) { selectedRef.current = null; setSelected(null); highlightRef.current?.(null); }
    replaceLabelsRef.current?.();
  }, [shown]);

  // Save image: the graph as shown, as a PNG of the width picked (graphexport.js), with its key and a caption
  const scopeWords = (d) => (d.scope === "anomalies" ? "Anomalous source IPs" : d.scope === "all" ? "All source IPs"
    : d.scope === "entity" ? `Source IP ${d.entity}` : `${fmtNum(d.list?.entities.length ?? 0)} source IPs${d.list?.from ? ` (from ${d.list.from})` : ""}`);
  const saveImage = async () => {
    const s = sigma.current, g = graphRef.current, drawn = drawnRef.current;
    if (!s || !g || !shown || !drawn || saving) return;
    const scopeText = scopeWords(drawn);
    setSaving(true);
    try {
      const t = themeVars();
      const [h, se, pe] = [shown.counts.host[0], shown.counts.session[0], shown.counts.peer[0]];
      const listedShown = g.filterNodes((k, a) => a.data?.listed && shown.nodes.has(k));
      const key = [
        { shape: "square", color: t.host, text: "Source IP" },
        { shape: "circle", color: t.s1, text: "Normal session" },
        { shape: "diamond", color: t.s2, text: "OUTLIER session" },
        { shape: "triangle", color: t.s3, text: "CLUSTER session" },
        { shape: "dot", color: t.peerInt, text: "Internal peer" },
        { shape: "dot", color: t.peerExt, text: "External peer" },
        { shape: "line", color: t.s3, text: "Same cluster" },
        ...(listedShown.length ? [{ shape: "ring", color: getComputedStyle(container.current).getPropertyValue("--fp-intel").trim() || "#7b3fb5", text: "listed by threat intel" }] : []),
      ];
      const saved = new Date();
      const caption = graphCaption({
        scope: scopeText, counts: { host: h, session: se, peer: pe }, filter: filterSummary(filter),
        pinned: selectedRef.current ? g.getNodeAttribute(selectedRef.current, "label") : null, runAt: run.at, saved,
      });
      const r = await renderGraphPng({
        live: s, makeRenderer: (box) => new Sigma(g, box, sigmaOptions(t, g)), applyStates,
        rings: listedShown.map((k) => ({ key: k })), ringColor: key[key.length - 1].color,
        key, caption, t, fontFamily: getComputedStyle(container.current).fontFamily || "sans-serif",
        target: imageWidth, gpuMax: gpuMaxSide(s.getWebGLContext()),
      });
      const name = exportFileName(drawn.scope === "entity" ? drawn.entity : drawn.scope === "entities" ? `${drawn.list?.entities.length ?? 0}-source-ips` : scopeText, saved);
      download(name, r.blob, "image/png");
      toast(`Saved ${name}: ${fmtNum(r.width)} x ${fmtNum(r.height)} px${r.clamped ? " (the largest image this browser's graphics can draw)" : ""}`, r.clamped ? "warn" : "info");
    } catch (e) {
      toast(`Could not save the image: ${e.message || e}`, "error");
    } finally {
      setSaving(false);
    }
  };

  const findNode = (text) => {
    const g = graphRef.current, s = sigma.current;
    if (!g || !s || !text) return;
    const needle = text.trim().toLowerCase();
    // among the nodes the filter shows; a match it hides is named
    const find = (ok) => g.findNode((k, a) => ok(k) && (a.label?.toLowerCase() === needle || k.toLowerCase().endsWith(needle)))
      || g.findNode((k, a) => ok(k) && (a.label?.toLowerCase().includes(needle) || k.toLowerCase().includes(needle)));
    const hit = find((k) => !shown || shown.nodes.has(k));
    if (!hit) {
      const hidden = shown ? find(() => true) : null;
      toast(hidden ? `${g.getNodeAttribute(hidden, "label")} is hidden by the filter (Reset filter shows it)` : `No node matches "${text}"`, "warn");
      return;
    }
    selectedRef.current = hit; setSelected(hit); highlightRef.current?.(hit);
    const d = s.getNodeDisplayData(hit);
    if (d) s.getCamera().animate({ x: d.x, y: d.y, ratio: 0.25 }, { duration: 500 });
  };

  if (!run) return <Empty title="No detection run yet">The graph shows the last detection run. Analyse traffic on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;

  const counts = data ? data.nodes.reduce((m, n) => { m[n.kind] = (m[n.kind] || 0) + 1; return m; }, {}) : {};
  return (
    <Card title="Network graph" sub="Source IPs (squares) own sessions; sessions connect to the peers they talked to. OUTLIER sessions are diamonds, CLUSTER sessions triangles, joined to their look-alikes on other source IPs. Hover to trace, click to pin, double-click a session to open it. Scroll zooms inside the graph.">
      <div class="fp-row" style={{ marginBottom: "10px" }}>
        <Seg value={scope} options={[["anomalies", "Anomalous source IPs"], ["all", "All source IPs"], ["entity", "One source IP"],
          ...(list ? [["entities", `${fmtNum(list.entities.length)} source IPs${list.from ? ` (from ${list.from})` : ""}`]] : [])]}
             onChange={(v) => { setScope(v); if (v !== "entity") draw({ scope: v }); else if (entity) draw({ scope: v }); }} />
        {scope === "entities" && list?.more > 0 && <span class="fp-small fp-muted">the first {fmtNum(list.entities.length)} by the list's order, and {fmtNum(list.more)} more</span>}
        {scope === "entity" && (
          <select class="fp-input" value={entity} aria-label="Source IP" onChange={(e) => { setEntity(e.target.value); draw({ scope: "entity", entity: e.target.value }); }}>
            <option value="">Pick a source IP…</option>
            {hosts.map((h) => <option key={h.entity} value={h.entity}>{h.entity}{h.anomalies ? ` (${h.anomalies} anomalous)` : ""}</option>)}
          </select>
        )}
        <Seg value={layout} options={[["force", "Force"], ["columns", "Columns"]]} onChange={(v) => { setLayout(v); draw({ layout: v }); }} />
        <label class="fp-check">max sessions <input class="fp-input" type="number" min="50" max="20000" step="50" value={maxText} style={{ width: "80px" }} onInput={(e) => setMaxText(e.target.value)} onBlur={() => setMaxText(String(maxSessions))} /></label>
        <button class="fp-btn sm" type="button" onClick={() => draw()}>Redraw</button>
        <span style={{ flex: 1 }} />
        <form onSubmit={(e) => { e.preventDefault(); findNode(search); }} class="fp-row">
          <input class="fp-input" type="search" placeholder="Find IP or session" value={search} onInput={(e) => setSearch(e.target.value)} aria-label="Find node" />
          <button class="fp-btn sm" type="submit">Find</button>
        </form>
        <button class="fp-btn sm" type="button" onClick={() => sigma.current?.getCamera().reset({ duration: 300 })}>Fit</button>
      </div>
      <div class="fp-row fp-graph-filter" role="group" aria-label="Filter the graph" style={{ marginBottom: "10px", columnGap: "18px" }}>
        {/* each group wraps as one: its name with its controls (not .fp-row, whose rows after the first move down) */}
        <span style={GROUP}>
          <span class="fp-small fp-muted">Sessions</span>
          <label class="fp-check"><input type="checkbox" checked={filter.normal} onChange={(e) => setF("normal", e.target.checked)} />Normal</label>
          <label class="fp-check"><input type="checkbox" checked={filter.outlier} onChange={(e) => setF("outlier", e.target.checked)} />OUTLIER</label>
          <label class="fp-check"><input type="checkbox" checked={filter.cluster} onChange={(e) => setF("cluster", e.target.checked)} />CLUSTER</label>
        </span>
        <span style={GROUP}>
          <span class="fp-small fp-muted">Peers</span>
          <label class="fp-check"><input type="checkbox" checked={filter.internal} onChange={(e) => setF("internal", e.target.checked)} />Internal</label>
          <label class="fp-check"><input type="checkbox" checked={filter.external} onChange={(e) => setF("external", e.target.checked)} />External</label>
          <label class="fp-check" title="Only peers listed by threat intel, and the sessions that reached them"><input type="checkbox" checked={filter.listedOnly} onChange={(e) => setF("listedOnly", e.target.checked)} />Listed only</label>
        </span>
        <span style={GROUP}>
          <label class="fp-check">min flows <input class="fp-input" type="number" min="1" step="1" value={filter.minFlows} style={{ width: "64px" }} onInput={(e) => setF("minFlows", e.target.value)} /></label>
          <label class="fp-check" title="A service (3389/tcp), a port (443), a protocol (udp) or part of a service">service <input class="fp-input" type="search" placeholder="e.g. 3389/tcp" value={filter.service} style={{ width: "120px" }} onInput={(e) => setF("service", e.target.value)} /></label>
          {isFiltering(filter) && <button class="fp-btn sm" type="button" onClick={() => setFilter(GRAPH_FILTER_DEFAULT)}>Reset filter</button>}
        </span>
        <span style={{ flex: 1 }} />
        <span style={GROUP}>
          <select class="fp-input" value={imageWidth} aria-label="Image width" onChange={(e) => setImageWidth(Number(e.target.value))}>
            {EXPORT_WIDTHS.map(([w, label]) => <option key={w} value={w}>{label}</option>)}
          </select>
          <button class="fp-btn sm" type="button" disabled={!data || !!glError || saving}
                  title={!data ? "Save image needs a graph: lay one out first" : glError ? "Save image needs WebGL2, as the graph does"
                    : saving ? "Saving the image…" : "The graph as shown (zoom, filter, pinned node) as a PNG image, with its key and a caption"}
                  onClick={saveImage}>{saving ? "Saving…" : "Save image (PNG)"}</button>
        </span>
      </div>
      {data && layoutOp.waiting && <p class="fp-small fp-muted" role="status" style={{ margin: "0 0 8px" }}>{waitingText(layoutOp.waiting)}</p>}
      <div class="fp-graph" ref={container}>
        {glError && <div class="fp-empty"><h2>The graph needs WebGL2</h2>{glError}</div>}
        {!data && !glError && <div class="fp-empty" role="status">{layoutOp.waiting ? waitingText(layoutOp.waiting) : "Laying out…"}</div>}
        {graphRef.current && selected && <NodeInfo graph={graphRef.current} node={selected} onOpen={openSession}
          onClose={() => { selectedRef.current = null; setSelected(null); highlightRef.current?.(null); }}
          onHost={(h) => { setScope("entity"); setEntity(h); draw({ scope: "entity", entity: h }); }} />}
      </div>
      <div class="fp-row" style={{ justifyContent: "space-between", marginTop: "8px" }}>
        <div class="fp-legend">
          <span class="k"><span class="sw sq" style={{ background: "var(--host-node)" }} />Source IP</span>
          <span class="k"><span class="sw" style={{ background: "var(--series-1)" }} />Normal session</span>
          <span class="k"><span class="sw diamond" style={{ background: "var(--series-2)" }} />OUTLIER session</span>
          <span class="k"><span class="sw" style={{ background: "var(--series-3)", borderRadius: 0, clipPath: "polygon(50% 0, 100% 100%, 0 100%)" }} />CLUSTER session</span>
          <span class="k"><span class="sw" style={{ background: "var(--peer-int)", width: "8px", height: "8px" }} />Internal peer</span>
          <span class="k"><span class="sw" style={{ background: "var(--peer-ext)", width: "8px", height: "8px" }} />External peer</span>
          <span class="k"><span class="sw line" style={{ background: "var(--series-3)" }} />Same cluster</span>
          {data?.nodes.some((n) => n.listed) && <span class="k"><span class="sw" aria-hidden="true" style={{ background: "transparent", border: "2px solid var(--fp-intel)", boxSizing: "border-box" }} />listed by threat intel</span>}
        </div>
        {data && (shown && isFiltering(filter)
          ? <span class="fp-small fp-muted" role="status">Filter shows {fmtNum(shown.counts.host[0])} of {fmtNum(counts.host || 0)} source IPs · {fmtNum(shown.counts.session[0])} of {fmtNum(counts.session || 0)} sessions · {fmtNum(shown.counts.peer[0])} of {fmtNum(counts.peer || 0)} peers</span>
          : <span class="fp-small fp-muted">{fmtNum(counts.host || 0)} source IPs · {fmtNum(counts.session || 0)} sessions · {fmtNum(counts.peer || 0)} peers · {fmtNum(data.edges.length)} edges</span>)}
      </div>
    </Card>
  );
}
