// Rendering the page's Preact components in node tests: a small DOM (elements, text, attributes and properties, events,
// focus) and the components bundled with esbuild (JSX; one copy of Preact shared by the components and the test).
// Enough for forms: the tests type into fields, click buttons and read what the fields and notes show. Preact writes the
// state's value into a field whose value differs from it at each render, as in a browser, so a field that loses typed text
// to a re-render loses it here too. A field's text and caret follow Chromium's (checked in headless Chromium): a key goes
// in at the caret; a value written by script that changes the text puts the caret at the end; a number field
// (type=number) reads "2." as "2" and an unfinished "-" or "1e" as "", takes from a script only a valid number ("2." or
// "abc" empties it), and a script write of the value it already reads while it shows other text ("2" while "2." is shown)
// replaces the text and puts the caret at the start (a 5 typed next makes "52").
import * as esbuild from "esbuild";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const UI = join(dirname(fileURLToPath(import.meta.url)), "../src/ui");
const HTML = "http://www.w3.org/1999/xhtml";

class FakeNode {
  constructor(doc, nodeType, nodeName) {
    this.ownerDocument = doc;
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.parentNode = null;
    this.childNodes = [];
  }
  get firstChild() { return this.childNodes[0] ?? null; }
  get lastChild() { return this.childNodes.at(-1) ?? null; }
  get nextSibling() { const s = this.parentNode?.childNodes; return s ? s[s.indexOf(this) + 1] ?? null : null; }
  get previousSibling() { const s = this.parentNode?.childNodes; return s ? s[s.indexOf(this) - 1] ?? null : null; }
  get isConnected() { return this.ownerDocument.body.contains(this); }
  insertBefore(node, ref) {
    node.parentNode?.removeChild(node);
    const i = ref ? this.childNodes.indexOf(ref) : -1;
    if (i < 0) this.childNodes.push(node); else this.childNodes.splice(i, 0, node);
    node.parentNode = this;
    return node;
  }
  appendChild(node) { return this.insertBefore(node, null); }
  removeChild(node) {
    const i = this.childNodes.indexOf(node);
    if (i >= 0) this.childNodes.splice(i, 1);
    node.parentNode = null;
    // a removed element that had the focus loses it, as in a browser (the focus goes back to the body)
    if (node.contains(this.ownerDocument.activeElement)) this.ownerDocument.activeElement = this.ownerDocument.body;
    return node;
  }
  remove() { this.parentNode?.removeChild(this); }
  contains(node) { for (let n = node; n; n = n.parentNode) if (n === this) return true; return false; }
  // a failed assertion prints a node as one short line: printed whole, a node holds the page and Preact's tree around it,
  // and the text ran to gigabytes
  [Symbol.for("nodejs.util.inspect.custom")]() {
    return this.nodeType === 1 ? `<${this.localName}${this.id ? ` id="${this.id}"` : ""}>${this.textContent.slice(0, 60)}` : `${this.nodeName} ${this.textContent.slice(0, 60)}`;
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) {
    for (const c of [...this.childNodes]) this.removeChild(c);
    if (v !== "" && v != null) this.appendChild(this.ownerDocument.createTextNode(v));
  }
}

class FakeText extends FakeNode {
  constructor(doc, data) { super(doc, 3, "#text"); this.data = String(data); }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
  get nodeValue() { return this.data; }
}

class FakeElement extends FakeNode {
  constructor(doc, ns, name) {
    super(doc, 1, name.toUpperCase());
    this.namespaceURI = ns;
    this.localName = name;
    this.tagName = this.nodeName;
    this.attrs = new Map();
    this.listeners = new Map();
    this.style = { cssText: "", setProperty(k, v) { this[k] = v; } };
    this.innerHTML = "";
    this.checked = false;
    this._text = ""; // what the field shows (a number field's value is read from it)
    this._caret = 0;
  }
  get attributes() { return [...this.attrs].map(([name, value]) => ({ name, value })); }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  get id() { return this.getAttribute("id") ?? ""; }
  set id(v) { this.setAttribute("id", v); }
  // a field's value is text, as in a browser (Preact writes numbers too); a number field's as Chromium's (above)
  get isNumber() { return this.localName === "input" && this.getAttribute("type") === "number"; }
  get value() { return this.isNumber ? numberValue(this._text) : this._text; }
  set value(v) {
    const text = v == null ? "" : String(v), was = this.value;
    const next = this.isNumber && !VALID_NUMBER.test(text) ? "" : text;
    if (next === this._text) return; // the same text: nothing changes, the caret stays
    this._text = next;
    this._caret = this.isNumber && next === was ? 0 : next.length;
  }
  /** A key typed by the user at the caret (not a script write: a number field takes "2." while it is typed). */
  typeKey(ch) {
    this._text = this._text.slice(0, this._caret) + ch + this._text.slice(this._caret);
    this._caret += ch.length;
  }
  /** What the field shows (a number field can show "2." and read "2"). */
  get shownText() { return this._text; }
  get disabled() { return this.hasAttribute("disabled"); }
  addEventListener(type, fn) { if (!this.listeners.has(type)) this.listeners.set(type, new Set()); this.listeners.get(type).add(fn); }
  removeEventListener(type, fn) { this.listeners.get(type)?.delete(fn); }
  dispatchEvent(ev) {
    ev.target ??= this;
    for (let n = this; n && !ev.cancelBubble; n = ev.bubbles === false ? null : n.parentNode) {
      ev.currentTarget = n;
      for (const fn of [...(n.listeners?.get(ev.type) || [])]) fn.call(n, ev);
    }
    return !ev.defaultPrevented;
  }
  focus() { this.ownerDocument.activeElement = this; }
  blur() { if (this.ownerDocument.activeElement === this) this.ownerDocument.activeElement = this.ownerDocument.body; }
  // a click by script (a download's link, a file input's button): the click event; a link goes nowhere, a file input opens no
  // dialog (chooseFiles stands for one)
  click() { this.dispatchEvent(event("click", this)); }
}

// HTML's valid floating-point number, the only text a number field takes from a script
const VALID_NUMBER = /^-?(\d+(\.\d+)?|\.\d+)([eE][-+]?\d+)?$/;
// what a number field reads while it shows `text`: the text when it is a valid number, the number before a trailing
// decimal point ("2." reads "2"), otherwise "" (unfinished: "-", "1e", ".")
const numberValue = (text) => (VALID_NUMBER.test(text) ? text : /^-?\d+\.$/.test(text) ? text.slice(0, -1) : "");

class FakeDocument extends FakeNode {
  constructor() {
    super(null, 9, "#document");
    this.ownerDocument = this;
    this.listeners = new Map();
    this.cookie = "";
    this.visibilityState = "visible";
    this.body = this.createElement("body");
    this.appendChild(this.body);
    this.activeElement = this.body;
  }
  createElementNS(ns, name) { return new FakeElement(this, ns, name); }
  createElement(name) { return new FakeElement(this, HTML, name); }
  createTextNode(data) { return new FakeText(this, data); }
  getElementById(id) { return find(this.body, (el) => el.id === id); }
  // a selector of one class, id or tag (".fp-root", "#fp-set-save", "textarea")
  querySelector(sel) { return find(this.body, matcher(sel)); }
  querySelectorAll(sel) { return findAll(this.body, matcher(sel)); }
  addEventListener(type, fn) { if (!this.listeners.has(type)) this.listeners.set(type, new Set()); this.listeners.get(type).add(fn); }
  removeEventListener(type, fn) { this.listeners.get(type)?.delete(fn); }
}

const matcher = (sel) => (sel.startsWith(".") ? (el) => (el.getAttribute("class") || "").split(/\s+/).includes(sel.slice(1))
  : sel.startsWith("#") ? (el) => el.id === sel.slice(1) : (el) => el.localName === sel);

/**
 * A new page: `document` (and a `window` that takes listeners) for the components, and a root element to render into.
 * The page itself (app.jsx) also finds location, history, matchMedia and localStorage; `hash` is the location's at the start.
 */
export function newPage({ hash = "" } = {}) {
  const document = new FakeDocument();
  const root = document.createElement("div");
  document.body.appendChild(root);
  globalThis.document = document;
  globalThis.window = { addEventListener() {}, removeEventListener() {}, isSecureContext: true };
  const location = { hash };
  const store = new Map();
  Object.assign(globalThis, {
    location, history: { replaceState(_s, _t, url) { location.hash = String(url); } },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
  });
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: {
    getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => { store.set(k, String(v)); }, removeItem: (k) => { store.delete(k); } } });
  return { document, root };
}

/** Every element under `node` (itself included) for which pred(el) holds, in document order. */
export function findAll(node, pred) {
  const out = [];
  const walk = (n) => { if (n.nodeType === 1 && pred(n)) out.push(n); for (const c of n.childNodes) walk(c); };
  walk(node);
  return out;
}
export const find = (node, pred) => findAll(node, pred)[0] ?? null;
/** The element `tag` whose text is `text` (trimmed), e.g. a button by its label. */
export const byText = (node, tag, text) => find(node, (el) => el.localName === tag && el.textContent.trim() === text);
/**
 * An element's accessible name as a screen reader gets it (the accessible name computation, for the page's elements):
 * aria-labelledby's elements' names, else a non-empty aria-label, else the text of its content (an element or subtree with
 * aria-hidden="true" or the hidden attribute left out; words hidden by CSS only, such as .fp-sr's, are read), else its
 * title. Spaces run together and are trimmed.
 */
export function accessibleName(el) {
  const doc = el.ownerDocument;
  const by = (el.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean).map((id) => doc.getElementById(id)).filter(Boolean);
  const squash = (t) => t.replace(/\s+/g, " ").trim();
  if (by.length) return squash(by.map((n) => contentText(n)).join(" "));
  const label = el.getAttribute("aria-label");
  if (label && label.trim()) return squash(label);
  return squash(contentText(el)) || squash(el.getAttribute("title") || "");
}
const contentText = (n) => (n.nodeType === 3 ? n.data : n.nodeType !== 1 || n.getAttribute("aria-hidden") === "true" || n.hasAttribute("hidden") ? ""
  : n.childNodes.map(contentText).join(""));
/** The input, select or textarea inside the label whose text starts with `label` (the page's `<label>Margin<input/></label>`). */
export function fieldIn(node, label) {
  const l = find(node, (el) => el.localName === "label" && el.textContent.trim().startsWith(label));
  return l && find(l, (el) => ["input", "select", "textarea"].includes(el.localName));
}

const event = (type, target, extra = {}) => ({
  type, target, bubbles: true, defaultPrevented: false, cancelBubble: false,
  preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this.cancelBubble = true; }, ...extra,
});

/** Lets Preact render and run its effects (state updates render in a microtask, effects after a timeout). */
export async function settle(rounds = 4) {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setTimeout(r, 0));
}
/** A click on `el`, then the renders it causes. */
export async function click(el) {
  if (!el) throw new Error("click: no element");
  if (el.disabled) throw new Error(`click: ${el.textContent.trim() || el.localName} is disabled`);
  el.dispatchEvent(event("click", el));
  await settle();
}
/**
 * The elements Tab reaches inside `root`, in order (sequential focus navigation; the page sets no positive tabindex):
 * buttons, fields, links with an href and elements with tabindex >= 0, not disabled, not hidden; tabindex -1 is left out.
 */
export function tabOrder(root) {
  const out = [];
  const walk = (n) => {
    if (n.nodeType !== 1 || n.hasAttribute("hidden")) return;
    const ti = n.getAttribute("tabindex") ?? n.getAttribute("tabIndex");
    const native = ["button", "input", "select", "textarea"].includes(n.localName) || (n.localName === "a" && n.hasAttribute("href"));
    if (!n.disabled && (ti !== null ? Number(ti) >= 0 : native) && n.getAttribute("type") !== "hidden") out.push(n);
    for (const c of n.childNodes) walk(c);
  };
  walk(root);
  return out;
}
/**
 * A key pressed while `el` has the focus: keydown (it bubbles), then what a browser does by default: Enter or Space on a
 * button clicks it. Then the renders it causes.
 */
export async function press(el, key) {
  if (!el) throw new Error("press: no element");
  el.focus();
  const ev = event("keydown", el, { key });
  el.dispatchEvent(ev);
  if (!ev.defaultPrevented && el.localName === "button" && !el.disabled && (key === "Enter" || key === " ")) el.dispatchEvent(event("click", el));
  await settle();
}
/** Lets the renders already queued run (Preact renders in a microtask), not the effects (at the next timeout). */
export async function microtasks(n = 5) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}
/**
 * Types `text` into the field key by key, as a user does: the field has the focus, each key goes in at the caret, fires
 * input and renders. clear: the field's text is selected and deleted first; otherwise the keys go where the caret is (at
 * the end after the field's last script write that changed it; at the start after a number field's text was replaced by
 * the value it already read). settleEach: false leaves the renders to the caller (keys typed between a render and its
 * effects).
 */
export async function type(el, text, { clear = true, settleEach = true } = {}) {
  if (!el) throw new Error("type: no field");
  el.focus();
  if (clear) { el._text = ""; el._caret = 0; el.dispatchEvent(event("input", el)); if (settleEach) await settle(); }
  const seen = [];
  for (const ch of text) {
    el.typeKey(ch);
    el.dispatchEvent(event("input", el));
    if (settleEach) await settle();
    seen.push(el.value);
  }
  return seen; // what the field reads after each key (and its render), as a script reads it (el.value)
}
/** The field loses the focus (a click elsewhere): blur, and the change event a browser fires when the value changed. */
export async function leave(el) {
  el.blur();
  el.dispatchEvent(event("blur", el, { bubbles: false }));
  await settle();
}
/** A checkbox clicked: it is ticked or unticked, and fires change. */
export async function toggle(el) {
  el.checked = !el.checked;
  el.dispatchEvent(event("change", el));
  await settle();
}
/** Files chosen in a file input's dialog (the browser's File objects): its files, then change. */
export async function chooseFiles(el, files) {
  if (!el) throw new Error("chooseFiles: no file input");
  el.files = files;
  el.dispatchEvent(event("change", el));
  await settle();
}
/** A select set to `value`, as a user picks an option (change event). */
export async function choose(el, value) {
  el.value = value;
  el.dispatchEvent(event("change", el));
  await settle();
}

// app.jsx brings every view and the charting libraries: a view under test gets its context (Ctx) alone, and the page itself
// (app.jsx, { app: true }) gets the views that draw charts or graphs (ECharts, sigma.js: canvas and WebGL) as placeholders
// (a <div data-view="...">, which hands the page's context to the test), the Data, Settings and Anomalies views as they
// are; views: [...] keeps those named as they are
// too (with charts: "stub"; the Network graph's sigma.js renderer then throws as without WebGL2, so the view shows its
// layout's counts and its "needs WebGL2" box)
const STUB_VIEWS = { overview: "OverviewView", patterns: "PatternsView", campaigns: "CampaignsView", threats: "ThreatsView", destinations: "DestinationsView", graph: "GraphView",
                     map: "MapView", vdb: "VectorDbView" };
const viewStubs = (real = []) => ({
  name: "fortiprint-test-view-stubs",
  setup(b) {
    b.onResolve({ filter: /^\.\/views\/(overview|patterns|campaigns|threats|destinations|graph|map|vdb)\.jsx$/ }, (a) => {
      const view = a.path.match(/views\/(\w+)\.jsx$/)[1];
      return a.importer.endsWith("app.jsx") && !real.includes(view) ? { path: view, namespace: "fp-stub" } : undefined;
    });
    // the placeholder also hands the page's context to the test while it is shown (globalThis.fpPageCtx: the engine as the
    // page calls it, busyNow, idle...), for what no button of the page asks for alone
    b.onLoad({ filter: /.*/, namespace: "fp-stub" }, (a) => ({ resolveDir: UI, loader: "js",
      contents: `import { h } from "preact"; import { useContext } from "preact/hooks"; import { Ctx } from "./app.jsx";
        export const ${STUB_VIEWS[a.path]} = () => { globalThis.fpPageCtx = useContext(Ctx); return h("div", { "data-view": ${JSON.stringify(a.path)} }); };` }));
  },
});
// sigma.js in place: its renderer throws when made, as in a browser without WebGL2 (graph.jsx shows its "needs WebGL2" box)
const sigmaStub = {
  name: "fortiprint-test-sigma-stub",
  setup(b) {
    b.onResolve({ filter: /^sigma(\/rendering)?$/ }, (a) => ({ path: a.path, namespace: "fp-sigma" }));
    b.onLoad({ filter: /.*/, namespace: "fp-sigma" }, (a) => ({ resolveDir: UI, loader: "js", contents: a.path === "sigma"
      ? 'export default class Sigma { constructor() { throw new Error("WebGL2 is not available (test DOM)"); } }'
      : "export const sdfCircle = () => ({}), sdfSquare = () => ({}), sdfDiamond = () => ({}), sdfTriangle = () => ({});" }));
  },
};
// sigma: "record" puts in place a sigma.js renderer that draws nothing and records what the Network graph view gives it
// (globalThis.fpSigma: the graph, the options, the event handlers; emit(event) calls them), with the measures the view
// reads: the graph's box (dims, 800 x 600 px), the nodes' positions framed in it (stage padding 24 px; the camera's ratio
// zooms around the centre), node sizes as radii in px, and a label's box from its length (6 px a character, 12 px high, 3 px
// from the node, centred above and below; a labelBackground's padding around it when one is given), at the side asked for
// (sigma.js's nodeLabelBox, which records its calls in nodeLabelBoxCalls). Its camera has the methods of sigma.js's own
// Camera, read from the bundled sigma.js's declarations (no more: a call to a method sigma.js has not throws, as in the
// browser), each recording its calls in camera.calls; animate and reset move it at once.
const CAMERA_METHODS = [...readFileSync(join(UI, "../../node_modules/sigma/dist/declarations/src/core/camera.d.ts"), "utf8").split("export default class Camera")[1].matchAll(/^ {4}(?!private |static |get )(\w+)\(/gm)].map((m) => m[1]);
if (!CAMERA_METHODS.includes("reset") || !CAMERA_METHODS.includes("animate")) throw new Error(`sigma.js's Camera declarations not read: ${CAMERA_METHODS}`);
const SIGMA_RECORD = `
const CAMERA_METHODS = ${JSON.stringify(CAMERA_METHODS)};
const HOME = { x: 0.5, y: 0.5, ratio: 1, angle: 0 };
const textBox = (d, r) => {
  const w = d.label.length * 6, h = 12, m = 3;
  switch (d.labelPosition || "right") {
    case "left": return { minX: -(r + m + w), maxX: -(r + m), minY: -h / 2, maxY: h / 2 };
    case "above": return { minX: -w / 2, maxX: w / 2, minY: -(r + m + h), maxY: -(r + m) };
    case "below": return { minX: -w / 2, maxX: w / 2, minY: r + m, maxY: r + m + h };
    default: return { minX: r + m, maxX: r + m + w, minY: -h / 2, maxY: h / 2 };
  }
};
const box = (d, r) => {
  if (!d.label || d.labelVisibility === "hidden") return null;
  const b = textBox(d, r), p = d.labelBackgroundColor ? d.labelBackgroundPadding || 0 : 0;
  return { minX: b.minX - p, maxX: b.maxX + p, minY: b.minY - p, maxY: b.maxY + p };
};
export default class Sigma {
  constructor(graph, container, options) {
    Object.assign(this, { graph, container, options, handlers: new Map(), camera: { x: 0.5, y: 0.5, ratio: 1, angle: 0 }, dims: { width: 800, height: 600 }, killed: false,
                          nodeStates: new Map(), edgeStates: new Map(), graphState: {} });
    this.nodeLabelBoxCalls = [];
    this.labelRenderer = { nodeLabelBox: (d, r) => { this.nodeLabelBoxCalls.push(d); return box(d, r); } };
    const cam = this.camera;
    this.cameraApi = { calls: [] };
    for (const name of CAMERA_METHODS) this.cameraApi[name] = (...args) => {
      this.cameraApi.calls.push([name, ...args]);
      if (name === "getState") return { ...cam };
      if (name === "animate") { Object.assign(cam, args[0]); return Promise.resolve(); }
      if (name === "reset") { Object.assign(cam, HOME); return Promise.resolve(); }
      return name === "isAnimating" ? false : this.cameraApi;
    };
    globalThis.fpSigma = this;
  }
  on(ev, fn) { if (!this.handlers.has(ev)) this.handlers.set(ev, []); this.handlers.get(ev).push(fn); return this; }
  emit(ev, arg) { for (const fn of this.handlers.get(ev) || []) fn(arg); }
  getGraph() { return this.graph; }
  getNodeDisplayData(k) {
    if (!this.graph.hasNode(k)) return undefined;
    const a = this.graph.getNodeAttributes(k);
    return { x: a.x, y: a.y, size: a.size, label: a.label, labelPosition: a.labelPos ?? "right", visibility: "visible" };
  }
  framedGraphToViewport(d) {
    const xs = this.graph.mapNodes((k, a) => a.x), ys = this.graph.mapNodes((k, a) => a.y), pad = 24;
    const [x0, x1, y0, y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
    const k = Math.min((this.dims.width - 2 * pad) / ((x1 - x0) || 1), (this.dims.height - 2 * pad) / ((y1 - y0) || 1)) / this.camera.ratio;
    return { x: this.dims.width / 2 + (d.x - (x0 + x1) / 2) * k, y: this.dims.height / 2 - (d.y - (y0 + y1) / 2) * k };
  }
  scaleSize(s) { return s; }
  getCamera() { return this.cameraApi; }
  getDimensions() { return { ...this.dims }; }
  // node, edge and graph states as sigma.js keeps them (the filter's isHidden, the pinned node's isHighlighted...)
  setNodesState(keys, st) { for (const k of keys) this.nodeStates.set(k, { ...(this.nodeStates.get(k) || {}), ...st }); }
  setEdgesState(keys, st) { for (const k of keys) this.edgeStates.set(k, { ...(this.edgeStates.get(k) || {}), ...st }); }
  getNodeState(k) { return { isHovered: false, isHidden: false, isHighlighted: false, ...(this.nodeStates.get(k) || {}) }; }
  getEdgeState(k) { return { isHovered: false, isHidden: false, isHighlighted: false, ...(this.edgeStates.get(k) || {}) }; }
  setGraphState(st) { this.graphState = { ...this.graphState, ...st }; }
  kill() { this.killed = true; }
}`;
const sigmaRecord = {
  name: "fortiprint-test-sigma-record",
  setup(b) {
    b.onResolve({ filter: /^sigma(\/rendering)?$/ }, (a) => ({ path: a.path, namespace: "fp-sigma-rec" }));
    b.onLoad({ filter: /.*/, namespace: "fp-sigma-rec" }, (a) => ({ resolveDir: UI, loader: "js", contents: a.path === "sigma" ? SIGMA_RECORD
      : "export const sdfCircle = () => ({}), sdfSquare = () => ({}), sdfDiamond = () => ({}), sdfTriangle = () => ({});" }));
  },
};
// charts: "stub" puts charts.jsx's exports in place, each returning its first argument (an option builder gives back what
// it was given), and Chart a <div data-chart> that records its props in globalThis.fpCharts (a test calls a chart's onClick
// as a click on a point would)
const CHART_EXPORTS = [...readFileSync(join(UI, "charts.jsx"), "utf8").matchAll(/^export (?:function|const) (\w+)/gm)].map((m) => m[1]);
const chartStub = {
  name: "fortiprint-test-chart-stub",
  setup(b) {
    b.onResolve({ filter: /(^|\/)charts\.jsx$/ }, () => ({ path: "charts", namespace: "fp-charts" }));
    b.onLoad({ filter: /.*/, namespace: "fp-charts" }, () => ({ resolveDir: UI, loader: "js", contents: ['import { h } from "preact";',
      'export function Chart(props) { (globalThis.fpCharts ||= []).push(props); return h("div", { "data-chart": props.label || "" }); }',
      ...CHART_EXPORTS.filter((n) => n !== "Chart").map((n) => `export const ${n} = (a) => a ?? {};`)].join("\n") }));
  },
};
const ctxOnly = {
  name: "fortiprint-test-ctx-only",
  setup(b) {
    b.onResolve({ filter: /(^|\/)app\.jsx$/ }, () => ({ path: "app-ctx", namespace: "fp-test" }));
    b.onLoad({ filter: /.*/, namespace: "fp-test" }, () => ({
      contents: 'import { createContext } from "preact"; export const Ctx = createContext(null);', resolveDir: UI, loader: "js" }));
  },
};

/**
 * Bundles the modules of src/ui that `exports` names ({ "./views/settings.jsx": ["SettingsView"], ... }) with Preact's h,
 * render and options, the hooks, and the page context Ctx, and imports the bundle. Effects run at the next timeout (no
 * animation frame here). app: true bundles the page itself (app.jsx, its App and Ctx) with the chart views as placeholders,
 * but those named in views (["graph", "map", "vdb", "destinations"]); charts: "stub" bundles a view that draws charts with
 * placeholder charts (chartStub); sigma: "record" gives the Network graph the recording renderer (sigmaRecord) in place of
 * the one that throws.
 */
export async function loadUi(exports, { app = false, charts = null, views = [], sigma = null } = {}) {
  const lines = ['export { h, render, options, Fragment } from "preact";', 'export { useState, useRef, useEffect } from "preact/hooks";',
    'export { Ctx } from "./app.jsx";', ...Object.entries(exports).map(([mod, names]) => `export { ${names.join(", ")} } from ${JSON.stringify(mod)};`)];
  const r = await esbuild.build({
    stdin: { contents: lines.join("\n"), resolveDir: UI, loader: "js", sourcefile: "ui-test-entry.js" },
    bundle: true, write: false, format: "esm", platform: "browser", target: "node22", jsx: "automatic", jsxImportSource: "preact",
    loader: { ".css": "text" }, define: { __FP_VERSION__: '"test"', "process.env.NODE_ENV": '"production"' },
    plugins: [app ? viewStubs(views) : ctxOnly, ...(charts === "stub" ? [chartStub] : []), ...(sigma === "record" ? [sigmaRecord] : views.includes("graph") ? [sigmaStub] : [])], logLevel: "silent",
  });
  // imported from a file (in the OS temp dir), not a data: URL: an error's stack names the module once per frame, and a
  // data: URL is the whole bundle
  const dir = mkdtempSync(join(tmpdir(), "fp-ui-test-"));
  let ui;
  try {
    writeFileSync(join(dir, "ui.mjs"), r.outputFiles[0].text);
    ui = await import(pathToFileURL(join(dir, "ui.mjs")).href);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  ui.options.requestAnimationFrame = (cb) => setTimeout(cb, 0);
  // render as the bundle's, which also keeps the root rendered into until it is rendered empty (closePages)
  const render = (vnode, root, ...rest) => {
    if (vnode == null) mounted.delete(root); else mounted.set(root, ui);
    return ui.render(vnode, root, ...rest);
  };
  return { ...ui, render };
}

// every root a test rendered into and has not rendered empty since, with the bundle (its own copy of Preact) that rendered it
const mounted = new Map();
/**
 * Unmounts every page the tests left rendered (a test that failed or timed out before its close), so that nothing a view
 * started goes on: each view's effects are cleaned up (useViewOp's request is closed). now: the cleanups run at once, not at
 * the next timeout as Preact's passive effects do here, for the watchdog (test/_watchdog.mjs), which calls this while the
 * event loop is not running. Returns how many were unmounted.
 */
export function closePages({ now = false } = {}) {
  const roots = [...mounted];
  mounted.clear();
  for (const [root, ui] of roots) {
    const raf = ui.options.requestAnimationFrame;
    if (now) ui.options.requestAnimationFrame = (cb) => cb();
    try { ui.render(null, root); } catch { /* stopped in the middle of a render: unmounted as far as it went */ } finally { ui.options.requestAnimationFrame = raf; }
  }
  return roots.length;
}
