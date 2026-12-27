#!/usr/bin/env node
// npm run check:ui - the Settings tab's "unsaved changes" dot, as a real browser draws it, and the tab's name as a screen
// reader gets it. A developer check, not part of npm test (which needs node only): it needs Playwright and its Chromium
// (require("playwright"); install with `npm i -g playwright && npx playwright install chromium` where they are missing).
//
// It builds nothing. It serves a built page folder (default: fortiprint/appserver/static/pages, what npm run build wrote)
// on 127.0.0.1 as Splunk Web's page template loads it (window.$C set, so the page takes itself to be inside Splunk Web;
// nothing reaches Splunk: every other URL answers 404), and for each theme (light, dark) and window width (1480 and 760 px):
//   1. opens Settings, then Overview with nothing edited: the Settings tab has no dot and is named "Settings";
//   2. types another Minimum flows on Settings (an edit not saved), then opens Overview again;
//   3. reads the dot: its box (at least 4 x 4 px), that it sits beside the word Settings (its centre within the word's
//      height, at most 16 px after it), that the browser finds the dot at its own centre (nothing drawn over it), and a
//      screenshot of that box: at least 20 of its pixels in the theme's accent colour (--accent, within 60 summed
//      over red, green and blue), and the pixel at its centre too. A dot hidden by how it is painted (a shadow or border in
//      the bar's colour over it, its background clipped away, a blend mode, an opacity of 0 however written, padding with
//      the background clipped to an empty content box) has no such pixels, though its box and styles look right; the
//      rendered tests (test/forms.test.mjs, test/_css.mjs) read the style sheet's rules and cannot see paint;
//   4. reads the tab's accessible name (Chromium's): "Settings (unsaved changes)" (an aria-label or aria-hidden that takes
//      the words away fails here and in the rendered test);
//   5. (0.5.0, WP5) Campaigns → Approve a source…: the page reloaded (nothing edited: no dot), the seeded campaign history
//      (test/fixtures/history_30d.json) written into its storage, Campaigns (Across days) opened, the first campaign's
//      detail, Approve a source…: Settings is shown with the Approved sources field focused and the line "{ip}, , " at its
//      end; then Overview: the dot and the name as in 3 and 4 (the line is an edit not saved).
// Exits 0 when every case passes, 1 when one fails, 2 when it cannot run.
//
// usage: node tools/ui_dot_check.cjs [pages folder] [--json result.json] [--shots folder]
"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");

let chromium;
try {
  ({ chromium } = require("playwright"));
} catch {
  console.error("ui_dot_check: Playwright is not installed (npm i -g playwright && npx playwright install chromium)");
  process.exit(2);
}

const argv = process.argv.slice(2);
const option = (name) => { const i = argv.indexOf(name); return i < 0 ? null : argv.splice(i, 2)[1]; };
const JSON_OUT = option("--json"), SHOTS = option("--shots");
const PAGES = path.resolve(argv[0] || path.join(__dirname, "..", "fortiprint", "appserver", "static", "pages"));
const THEMES = ["light", "dark"], WIDTHS = [1480, 760];
const TOLERANCE = 60, MIN_ACCENT = 20, MIN_BOX = 4;
const NAME_UNSAVED = "Settings (unsaved changes)";
const HISTORY_FIXTURE = path.join(__dirname, "..", "test", "fixtures", "history_30d.json");
const DB_NAME = "fortiprint:ui-check"; // the page's database (main.jsx: fortiprint:{user})

const INDEX = '<!doctype html><html><head><meta charset="utf-8"><title>FortiPrint UI check</title></head><body>'
  + '<script src="/pages/fortiprint.js"></script></body></html>';
const TYPES = { ".js": "text/javascript", ".mjs": "text/javascript" };

function serve(dir) {
  const server = http.createServer((req, res) => {
    const u = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (u === "/") { res.writeHead(200, { "content-type": "text/html; charset=utf-8" }); res.end(INDEX); return; }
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

// the Settings tab as the page shows it: its dot's box, what the browser finds at the dot's centre, the accent colour
const readTab = (page) => page.evaluate(() => {
  const tab = [...document.querySelectorAll(".fp-tab")].find((t) => t.textContent.startsWith("Settings"));
  tab.scrollIntoView({ inline: "center", block: "nearest" });
  const dot = tab.querySelector(".fp-tabdot");
  const probe = document.createElement("span");
  probe.style.color = "var(--accent)";
  document.querySelector(".fp-root").appendChild(probe);
  const accent = getComputedStyle(probe).color.match(/\d+(\.\d+)?/g).slice(0, 3).map(Number);
  probe.remove();
  const box = dot && dot.getBoundingClientRect();
  const hit = box && box.width && box.height ? document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) : null;
  // the word Settings as drawn: the tab's first text
  const range = document.createRange();
  range.selectNodeContents([...tab.childNodes].find((n) => n.nodeType === 3 && n.data.trim()));
  const word = range.getBoundingClientRect();
  return { theme: document.querySelector(".fp-root").getAttribute("data-theme"), accent, text: tab.textContent,
    word: { x: word.x, y: word.y, w: word.width, h: word.height },
    dot: dot ? { x: box.x, y: box.y, w: box.width, h: box.height, centre_is_dot: !!hit && (hit === dot || dot.contains(hit)),
      centre_hits: hit ? (hit === dot ? "the dot" : `${hit.localName}.${hit.className}`) : null } : null };
});

// the pixels of a PNG screenshot, decoded by the browser: [[r, g, b], ...] row by row, and its width
const pixels = (decoder, png) => decoder.evaluate(async (b64) => {
  const img = new Image();
  img.src = `data:image/png;base64,${b64}`;
  await img.decode();
  const c = document.createElement("canvas");
  c.width = img.width; c.height = img.height;
  const g = c.getContext("2d");
  g.drawImage(img, 0, 0);
  const d = g.getImageData(0, 0, c.width, c.height).data, out = [];
  for (let i = 0; i < d.length; i += 4) out.push([d[i], d[i + 1], d[i + 2]]);
  return { width: c.width, height: c.height, px: out };
}, png.toString("base64"));

const near = (p, c) => Math.abs(p[0] - c[0]) + Math.abs(p[1] - c[1]) + Math.abs(p[2] - c[2]) < TOLERANCE;
const settingsName = async (page) => (await page.locator(".fp-tab", { hasText: "Settings" }).ariaSnapshot()).split("\n")[0];

async function check(browser, base, theme, width) {
  const id = `${theme}-${width}`;
  const r = { id, theme, width, failures: [] };
  const fail = (why) => r.failures.push(why);
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, deviceScaleFactor: 1, colorScheme: theme });
  try {
    await ctx.addInitScript((t) => {
      window.$C = { LOCALE: "en-US", USERNAME: "ui-check", APP: "fortiprint", MRSPARKLE_ROOT_PATH: "", MRSPARKLE_PORT_NUMBER: location.port };
      try { localStorage.setItem("fortiprint:theme", t); } catch { /* storage blocked */ }
    }, theme);
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(`${base}/#settings`);
    await page.waitForSelector("#fp-set-min_flows", { timeout: 60000 });
    // 1. nothing edited
    await page.click('.fp-tab:has-text("Overview")');
    await page.waitForTimeout(300);
    const before = await readTab(page);
    r.before = { dot: !!before.dot, name: await settingsName(page) };
    if (before.dot) fail("a dot with nothing edited");
    if (r.before.name !== '- tab "Settings"') fail(`nothing edited, the tab is named ${r.before.name}`);
    // 2. an edit not saved
    await page.click('.fp-tab:has-text("Settings")');
    await page.waitForSelector("#fp-set-min_flows");
    const was = await page.inputValue("#fp-set-min_flows");
    await page.fill("#fp-set-min_flows", String((Number(was) || 6) + 1));
    await page.click('.fp-tab:has-text("Overview")');
    await page.waitForTimeout(400);
    const t = await readTab(page);
    await page.waitForTimeout(100);
    r.theme_shown = t.theme;
    r.accent = t.accent;
    r.tab_text = t.text;
    if (t.theme !== theme) fail(`the page shows the ${t.theme} theme`);
    // 3. the dot as drawn
    await dotDrawn(ctx, page, t, width, r, fail, id, "settings_tab");
    // 4. the tab's name
    r.name = await settingsName(page);
    if (r.name !== `- tab "${NAME_UNSAVED}"`) fail(`the tab is named ${r.name}, not "${NAME_UNSAVED}"`);
    // 5. Campaigns → Approve a source… (WP5)
    r.approve = await approveSource(ctx, page, width, id);
    for (const f of r.approve.failures) fail(`Approve a source…: ${f}`);
    r.page_errors = errors;
    if (errors.length) fail(`page errors: ${errors.join("; ")}`);
  } catch (e) {
    fail(`could not check: ${e.message}`);
  } finally {
    await ctx.close();
  }
  r.pass = !r.failures.length;
  return r;
}

/** Campaigns → Approve a source… (check 5): its own record {line, focused, before, dot, pixels, name, failures}. */
async function approveSource(ctx, page, width, id) {
  const a = { failures: [] };
  const fail = (why) => a.failures.push(why);
  // a reload: the unsaved edit of checks 2-4 is gone (drafts live in the page)
  await page.reload();
  await page.waitForSelector(".fp-tab", { timeout: 60000 });
  await page.waitForFunction((n) => indexedDB.databases().then((d) => d.some((x) => x.name === n)), DB_NAME, { timeout: 60000 });
  a.seeded = await page.evaluate(async ({ name, h }) => {
    const db = await new Promise((res, rej) => { const q = indexedDB.open(name); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    if (!db.objectStoreNames.contains("kv")) { db.close(); return false; }
    await new Promise((res, rej) => { const tx = db.transaction("kv", "readwrite"); tx.objectStore("kv").put(h, "value:campaign_history"); tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
    db.close();
    return true;
  }, { name: DB_NAME, h: JSON.parse(fs.readFileSync(HISTORY_FIXTURE, "utf8")) });
  if (!a.seeded) { fail("the campaign history could not be written into the page's storage"); return a; }
  await page.click('.fp-tab:has-text("Overview")');
  await page.waitForTimeout(300);
  a.before = !!(await readTab(page)).dot;
  if (a.before) fail("a dot before Approve a source…");
  await page.click('.fp-tab:has-text("Campaigns")');
  await page.waitForSelector('table[aria-label="Campaigns across days"] tbody tr[data-row-key]', { timeout: 60000 });
  const row = page.locator('table[aria-label="Campaigns across days"] tbody tr[data-row-key]').first();
  const kid = await row.getAttribute("data-row-key");
  await row.click();
  await page.waitForFunction((k) => [...document.querySelectorAll(".fp-main h2")].some((h) => h.textContent === `Campaign ${k}`), kid, { timeout: 60000 });
  const ip = await page.evaluate(() => document.querySelector('.fp-main select[aria-label="Source IP to approve"]')?.value
    || document.querySelector('.fp-main table[aria-label^="Sessions of K"] tbody tr td:nth-child(2)')?.textContent.trim());
  a.campaign = kid;
  a.ip = ip;
  await page.click('.fp-main button:has-text("Approve a source…")');
  await page.waitForFunction(() => document.querySelector(".fp-tab[aria-selected=true]")?.textContent.startsWith("Settings"), null, { timeout: 30000 });
  await page.waitForSelector("#fp-set-approved_sources", { timeout: 30000 });
  await page.waitForTimeout(300);
  const f = await page.evaluate(() => ({ value: document.querySelector("#fp-set-approved_sources").value, focused: document.activeElement?.id || null }));
  a.line = f.value.split("\n").at(-1);
  a.focused = f.focused;
  if (a.line !== `${ip}, , `) fail(`the field's last line is ${JSON.stringify(a.line)}, not "${ip}, , "`);
  if (a.focused !== "fp-set-approved_sources") fail(`the focus is on ${a.focused}, not the Approved sources field`);
  await page.click('.fp-tab:has-text("Overview")');
  await page.waitForTimeout(400);
  const t = await readTab(page);
  const r = {};
  await dotDrawn(ctx, page, t, width, r, fail, id, "approve_settings_tab");
  a.dot = r.dot;
  a.pixels = r.pixels;
  a.name = await settingsName(page);
  if (a.name !== `- tab "${NAME_UNSAVED}"`) fail(`the tab is named ${a.name}, not "${NAME_UNSAVED}"`);
  return a;
}

/** Check 3 on the tab read as `t`: the dot's box, place, centre and pixels, into r (dot, pixels); a screenshot with --shots. */
async function dotDrawn(ctx, page, t, width, r, fail, id, shotName) {
    r.dot = t.dot;
    if (!t.dot) fail("no dot");
    else {
      if (t.dot.w < MIN_BOX || t.dot.h < MIN_BOX) fail(`the dot's box is ${t.dot.w} x ${t.dot.h} px`);
      const cy = t.dot.y + t.dot.h / 2, gap = t.dot.x - (t.word.x + t.word.w);
      if (cy < t.word.y || cy > t.word.y + t.word.h || gap < 0 || gap > 16) {
        fail(`the dot is not beside the word: its centre ${cy.toFixed(1)} px down, the word from ${t.word.y.toFixed(1)} to ${(t.word.y + t.word.h).toFixed(1)}, ${gap.toFixed(1)} px after it`);
      }
      if (!t.dot.centre_is_dot) fail(`at the dot's centre the browser finds ${t.dot.centre_hits}`);
      const clip = { x: Math.floor(t.dot.x), y: Math.floor(t.dot.y), width: Math.max(1, Math.ceil(t.dot.w)), height: Math.max(1, Math.ceil(t.dot.h)) };
      const inView = clip.x >= 0 && clip.y >= 0 && clip.x + clip.width <= width && clip.y + clip.height <= 900;
      if (!inView) fail("the dot is outside the window");
      else {
        const shot = await page.screenshot({ clip });
        const decoder = await ctx.newPage();
        const img = await pixels(decoder, shot);
        await decoder.close();
        const centre = img.px[Math.floor(img.height / 2) * img.width + Math.floor(img.width / 2)];
        r.pixels = { box: img.width * img.height, accent: img.px.filter((p) => near(p, t.accent)).length, centre };
        if (r.pixels.accent < MIN_ACCENT) fail(`${r.pixels.accent} of the dot's ${r.pixels.box} pixels are in the accent colour (at least ${MIN_ACCENT} needed)`);
        if (!near(centre, t.accent)) fail(`the dot's centre pixel is rgb(${centre.join(", ")}), not the accent rgb(${t.accent.join(", ")})`);
      }
      if (SHOTS) {
        const tb = await page.evaluate(() => { const b = [...document.querySelectorAll(".fp-tab")].find((x) => x.textContent.startsWith("Settings")).getBoundingClientRect(); return { x: b.x, y: b.y, width: b.width, height: b.height }; });
        fs.mkdirSync(SHOTS, { recursive: true });
        await page.screenshot({ path: path.join(SHOTS, `${shotName}_${id}.png`), clip: { x: Math.max(0, tb.x - 8), y: Math.max(0, tb.y - 4), width: tb.width + 16, height: tb.height + 8 } });
      }
    }
}

(async () => {
  if (!fs.existsSync(path.join(PAGES, "fortiprint.js"))) {
    console.error(`ui_dot_check: no fortiprint.js in ${PAGES} (run npm run build first, or name a built pages folder)`);
    process.exit(2);
  }
  const server = await serve(PAGES);
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch();
  const results = [];
  try {
    for (const theme of THEMES) for (const width of WIDTHS) results.push(await check(browser, base, theme, width));
  } finally {
    await browser.close();
    server.close();
  }
  const sha = require("crypto").createHash("sha256").update(fs.readFileSync(path.join(PAGES, "fortiprint.js"))).digest("hex");
  const out = { pages: PAGES, fortiprint_js_sha256: sha, pass: results.every((r) => r.pass), results };
  if (JSON_OUT) fs.writeFileSync(JSON_OUT, JSON.stringify(out, null, 1));
  for (const r of results) {
    console.log(`${r.pass ? "pass" : "FAIL"}  ${r.id.padEnd(10)} dot ${r.pixels ? `${r.pixels.accent}/${r.pixels.box} accent px` : "-"}  ${r.name || ""}  `
      + `Approve a source… (${r.approve?.campaign ?? "-"}, line ${JSON.stringify(r.approve?.line ?? null)}): dot ${r.approve?.pixels ? `${r.approve.pixels.accent}/${r.approve.pixels.box} accent px` : "-"}  ${r.approve?.name || ""}`);
    for (const f of r.failures) console.log(`      ${f}`);
  }
  console.log(`${out.pass ? "pass" : "FAIL"}: the Settings tab's dot and name, after a typed edit and after Campaigns → Approve a source…, ${results.filter((r) => r.pass).length} of ${results.length} cases (fortiprint.js ${sha.slice(0, 8)})`);
  process.exit(out.pass ? 0 : 1);
})();
