// Save the Network graph as a high-definition PNG. The view is drawn again, as shown (camera, filter, pinned node), by a
// second sigma.js renderer in a box of the same size off screen, at a higher pixel ratio: nodes, edges and labels keep
// their places and sizes and only gain pixels (labels are signed-distance text, so they stay sharp). The listed-address
// rings and a footer with the key and a caption are drawn on a 2D canvas under and around it. Nothing leaves the browser:
// the PNG is handed to the browser's download.

/** The widths offered, in pixels, and the default (4K). */
export const EXPORT_WIDTHS = [[1920, "1920 px"], [3840, "3840 px (4K)"], [7680, "7680 px (8K)"]];
export const EXPORT_DEFAULT_WIDTH = 3840;
/** Pixels of the footer (key and caption) at ratio 1, between rows and around them. */
const FOOT = { pad: 10, row: 20, gap: 18, sw: 12, swGap: 6, font: 12, caption: 11 };

/**
 * The pixel ratio and image size for a box of cssW x cssH shown at `target` pixels wide, kept within the GPU's largest
 * drawing size (gpuMax, both sides). ratio is at least 1; clamped says the target was cut down.
 */
export function exportSize(cssW, cssH, target, gpuMax = 8192) {
  const want = target / Math.max(1, cssW);
  const ratio = Math.max(1, Math.min(want, gpuMax / Math.max(1, cssW), gpuMax / Math.max(1, cssH)));
  return { ratio, width: Math.round(cssW * ratio), height: Math.round(cssH * ratio), clamped: ratio < want - 1e-9 };
}

/** The largest drawing the GPU takes on both sides (WebGL 2 viewport and renderbuffer limits), 4096 when unknown. */
export function gpuMaxSide(gl) {
  try {
    const vp = gl.getParameter(gl.MAX_VIEWPORT_DIMS), rb = gl.getParameter(gl.MAX_RENDERBUFFER_SIZE), tx = gl.getParameter(gl.MAX_TEXTURE_SIZE);
    const m = Math.min(vp?.[0] ?? 4096, vp?.[1] ?? 4096, rb || 4096, tx || 4096);
    return Number.isFinite(m) && m >= 1024 ? m : 4096;
  } catch { return 4096; }
}

/** The file name: fortiprint-graph-{scope}-{UTC yyyymmdd-hhmm}Z.png, the scope in lower case, letters, digits and dots. */
export function exportFileName(scope, at = new Date()) {
  const stamp = at.toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "-");
  const slug = String(scope ?? "").toLowerCase().replace(/[^a-z0-9.]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48) || "graph";
  return `fortiprint-graph-${slug}-${stamp}Z.png`;
}

/** A UTC time to the minute, as "2026-12-28 12:05 UTC" (t: a Date, or milliseconds since 1970). */
const utcMinute = (t) => { const d = new Date(t); return Number.isFinite(d.getTime()) ? `${d.toISOString().slice(0, 16).replace("T", " ")} UTC` : "unknown time"; };
const plural = (n, one) => `${n.toLocaleString("en-US")} ${one}${n === 1 ? "" : "s"}`;

/**
 * The caption under a saved graph image, two lines: what it shows (the scope, the counts shown, the filter in words or
 * "none", the pinned node), then the detection run's time (runAt: milliseconds, as the stored run's `at`) and when the
 * image was saved, both in UTC.
 */
export function graphCaption({ scope, counts, filter = "", pinned = null, runAt, saved }) {
  return [
    `FortiPrint network graph \u00b7 ${scope} \u00b7 ${plural(counts.host, "source IP")} \u00b7 ${plural(counts.session, "session")} \u00b7 ${plural(counts.peer, "peer")}`
      + ` \u00b7 filter: ${filter || "none"}${pinned ? ` \u00b7 pinned: ${pinned}` : ""}`,
    `Detection run of ${utcMinute(runAt)} \u00b7 saved ${utcMinute(saved)}`,
  ].join("\n");
}

/**
 * The footer's layout at ratio 1: the key's items in rows within `width` (each a swatch and its text), then the caption's
 * lines. measure(text, px) gives a text's width. Returns {height, rows: [[{item, x}]], lines: [string], rowsTop, linesTop}.
 */
export function footerLayout(items, caption, width, measure) {
  const rows = [[]];
  let x = FOOT.pad;
  for (const item of items) {
    const w = FOOT.sw + FOOT.swGap + measure(item.text, FOOT.font);
    if (x > FOOT.pad && x + w > width - FOOT.pad) { rows.push([]); x = FOOT.pad; }
    rows[rows.length - 1].push({ item, x });
    x += w + FOOT.gap;
  }
  // the caption, broken between words (at " \u00b7 " first) to fit
  const lines = [];
  for (const para of String(caption ?? "").split("\n")) {
    let line = "";
    for (const word of para.split(/(?<= \u00b7 )|(?<= )/)) {
      if (line && measure(line + word, FOOT.caption) > width - 2 * FOOT.pad) { lines.push(line.trimEnd()); line = word.trimStart(); }
      else line += word;
    }
    if (line) lines.push(line.trimEnd());
  }
  const rowsTop = FOOT.pad, linesTop = rowsTop + rows.filter((r) => r.length).length * FOOT.row + 4;
  return { rows: rows.filter((r) => r.length), lines, rowsTop, linesTop, height: linesTop + lines.length * (FOOT.caption + 5) + FOOT.pad };
}

function swatch(ctx, shape, color, x, y, s) {
  ctx.fillStyle = color; ctx.strokeStyle = color;
  const c = s / 2;
  ctx.beginPath();
  if (shape === "square") ctx.rect(x, y, s, s);
  else if (shape === "diamond") { ctx.moveTo(x + c, y); ctx.lineTo(x + s, y + c); ctx.lineTo(x + c, y + s); ctx.lineTo(x, y + c); ctx.closePath(); }
  else if (shape === "triangle") { ctx.moveTo(x + c, y); ctx.lineTo(x + s, y + s); ctx.lineTo(x, y + s); ctx.closePath(); }
  else if (shape === "line") { ctx.rect(x, y + c - 1, s, 2); }
  else if (shape === "ring") { ctx.lineWidth = 2; ctx.arc(x + c, y + c, c - 1, 0, 2 * Math.PI); ctx.stroke(); return; }
  else { const r = shape === "dot" ? s / 3 : c; ctx.arc(x + c, y + c, r, 0, 2 * Math.PI); }
  ctx.fill();
}

/**
 * Draw the graph as shown and return the PNG as a Blob. live: the sigma.js renderer on screen; makeRenderer(box): a new
 * renderer of the same graph and options in `box`; applyStates(renderer): the filter's and the pinned node's states;
 * rings: [{key}] the nodes to ring (listed by threat intel), ringColor; key: [{shape, color, text}]; caption: text;
 * t: the theme's colours (themeVars); fontFamily; target: the width asked; gpuMax. Resolves {blob, width, height, clamped}.
 */
export async function renderGraphPng({ live, makeRenderer, applyStates, rings = [], ringColor, key = [], caption = "", t, fontFamily, target, gpuMax }) {
  const { width: cssW, height: cssH } = live.getDimensions();
  const size = exportSize(cssW, cssH, target, gpuMax);
  const { ratio } = size;
  const out = document.createElement("canvas");
  const measureCtx = out.getContext("2d");
  const measure = (text, px) => { measureCtx.font = `${px}px ${fontFamily}`; return measureCtx.measureText(text).width; };
  const foot = footerLayout(key, caption, cssW, measure);
  out.width = size.width;
  out.height = size.height + Math.round(foot.height * ratio);
  const ctx = out.getContext("2d");
  ctx.fillStyle = t.surface;
  ctx.fillRect(0, 0, out.width, out.height);

  // the second renderer: off screen, the same size, built and drawn while the page's pixel ratio reads `ratio`
  const box = document.createElement("div");
  Object.assign(box.style, { position: "fixed", left: "-100000px", top: "0", width: `${cssW}px`, height: `${cssH}px`, pointerEvents: "none" });
  box.setAttribute("aria-hidden", "true");
  document.body.appendChild(box);
  const own = Object.getOwnPropertyDescriptor(window, "devicePixelRatio");
  let s2 = null;
  try {
    Object.defineProperty(window, "devicePixelRatio", { configurable: true, get: () => ratio });
    s2 = makeRenderer(box);
    s2.getCamera().setState(live.getCamera().getState());
    applyStates(s2);
    s2.refresh(); // a synchronous full draw: the canvas holds it until this task ends
    ctx.drawImage(s2.getStageCanvas(), 0, 0, size.width, size.height);
    if (rings.length) {
      ctx.strokeStyle = ringColor;
      ctx.lineWidth = 2 * ratio;
      for (const { key: k } of rings) {
        const d = s2.getNodeDisplayData(k);
        if (!d || s2.getNodeState(k)?.isHidden) continue;
        const p = s2.framedGraphToViewport(d), r = s2.scaleSize(d.size) + 3;
        ctx.beginPath(); ctx.arc(p.x * ratio, p.y * ratio, r * ratio, 0, 2 * Math.PI); ctx.stroke();
      }
    }
  } finally {
    if (own) Object.defineProperty(window, "devicePixelRatio", own); else delete window.devicePixelRatio;
    try { s2?.kill(); } catch { /* already gone */ }
    box.remove();
  }

  // the footer: a rule, the key, the caption
  const y0 = size.height;
  ctx.save();
  ctx.scale(ratio, ratio);
  const top = y0 / ratio;
  ctx.fillStyle = t.grid;
  ctx.fillRect(0, top, cssW, 1);
  ctx.textBaseline = "middle";
  foot.rows.forEach((row, i) => {
    const cy = top + foot.rowsTop + i * FOOT.row + FOOT.row / 2;
    for (const { item, x } of row) {
      swatch(ctx, item.shape, item.color, x, cy - FOOT.sw / 2, FOOT.sw);
      ctx.fillStyle = t.text; ctx.font = `${FOOT.font}px ${fontFamily}`;
      ctx.fillText(item.text, x + FOOT.sw + FOOT.swGap, cy);
    }
  });
  ctx.fillStyle = t.text2; ctx.font = `${FOOT.caption}px ${fontFamily}`;
  foot.lines.forEach((line, i) => ctx.fillText(line, FOOT.pad, top + foot.linesTop + i * (FOOT.caption + 5) + FOOT.caption / 2));
  ctx.restore();

  const blob = await new Promise((res, rej) => out.toBlob((b) => (b ? res(b) : rej(new Error("the browser could not encode the image"))), "image/png"));
  return { blob, width: out.width, height: out.height, clamped: size.clamped };
}
