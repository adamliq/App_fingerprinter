// Drive the real app in headless Chromium against a Splunk index and time each
// step a user takes: Splunk load (time-sliced), baseline build + IndexedDB save,
// auto-tune, live load, detection, every view, a vector query, and a reload
// that restores everything from IndexedDB. Also samples renderer memory and
// the origin's IndexedDB usage. info.engine: every engine call with its duration, the thresholds Apply set,
// the tune result's suggestions and the detect result's thresholds and anomalies.
//
//   BASE=http://localhost:8000 SPLUNK_PASSWORD_FILE=... INDEX_SEARCH='index=fortiprint_stress sourcetype=fortigate_traffic' \
//   BASELINE=2026-11-02/2026-11-07 LIVE=2026-11-07/2026-11-08 SHOTS=/tmp/shots node stress/ui_bench.cjs
const { chromium } = require("playwright");
const fs = require("fs");
const { execSync } = require("child_process");

const BASE = process.env.BASE || "http://localhost:8000";
const SHOTS = process.env.SHOTS || null;
const [bE, bL] = (process.env.BASELINE || "2026-11-02/2026-11-07").split("/");
const [lE, lL] = (process.env.LIVE || "2026-11-07/2026-11-08").split("/");
const epoch = (s) => String(Date.parse(`${s}T00:00:00Z`) / 1000);
const t0 = Date.now();
const log = (...a) => console.error(`[${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...a);
const out = { steps: {}, info: {} };

// peak RSS of Chromium renderer processes (page + its engine Web Worker live there)
let peakRss = 0;
const rssTimer = setInterval(() => {
  try {
    const kb = execSync("ps -eo rss,args | grep -E 'chrom.*--type=renderer' | grep -v grep | awk '{s+=$1} END{print s+0}'").toString().trim();
    peakRss = Math.max(peakRss, Number(kb) / 1024);
  } catch { /* ignore */ }
}, 1000);

(async () => {
  const pw = fs.readFileSync(process.env.SPLUNK_PASSWORD_FILE, "utf8").trim();
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1480, height: 980 }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => { errors.push(e.message); log("PAGEERROR", e.message); });
  page.on("console", (m) => { if (m.type() === "error") { errors.push(m.text()); log("CONSOLE", m.text().slice(0, 300)); } });
  // engine calls (method, duration) seen from the page: a view whose work takes less than the
  // progress box's appearance delay is timed by its call, not by a wait for the box
  await ctx.addInitScript(() => {
    const W = window.Worker, T = () => performance.timeOrigin + performance.now();
    // also kept (read before the reload, which resets them): the thresholds set by setConfig {cfg}, the tune result's
    // suggestions and groups, and the detect result's thresholds, summary and anomalies (entity, start, types, nn)
    window.__fp = { calls: [], cfgSet: [], tune: null, detect: null };
    window.Worker = class extends W {
      constructor(...a) {
        super(...a);
        const pend = new Map(), pm = this.postMessage.bind(this);
        this.postMessage = (m, ...r) => { try { if (m && m.method) pend.set(m.id, { method: m.method, t0: T() });
          if (m && m.method === "setConfig" && m.args && m.args.cfg) window.__fp.cfgSet.push(JSON.parse(JSON.stringify(m.args.cfg))); } catch {} return pm(m, ...r); };
        this.addEventListener("message", (e) => { try {
          const d = e.data;
          if (d && d.id != null && pend.has(d.id)) { const p = pend.get(d.id); pend.delete(d.id); window.__fp.calls.push({ method: p.method, ms: Math.round(T() - p.t0), ok: d.ok });
            const res = d.ok ? d.result : null;
            if (res && p.method === "tune") {
              window.__fp.tune = { sampled: res.sampled, outlier: res.suggested_outlier_threshold, cap_outlier: res.suggested_cap_outlier_threshold ?? null,
                cap_outlier_note: res.cap_outlier_note ?? null, loo_nn: res.loo_nn, groups: res.groups ?? null };
            }
            if (res && p.method === "detect" && res.run) {
              window.__fp.detect = { thresholds: res.run.thresholds, sessions: res.run.sessions, summary: res.summary,
                anomalies: (res.run.anomalies || []).map((x) => ({ entity: x.entity, start: x.start, types: x.types, nn: x.nn_score, cap_boundary: x.cap_boundary === true })) };
            }
          }
        } catch {} });
      }
    };
  });
  const cdp = await ctx.newCDPSession(page);
  await page.goto(`${BASE}/en-US/account/login`);
  await page.fill("#username", process.env.SPLUNK_USER || "admin");
  await page.fill("#password", pw);
  await Promise.all([page.waitForNavigation(), page.click("input[type=submit]")]);
  await page.goto(`${BASE}/en-US/app/fortiprint/fortiprint`);
  await page.waitForSelector(".fp-header");
  await page.waitForSelector(".fp-tab[aria-selected=true]");

  // wait until one more `method` call than `before` has answered, then for any progress box to go
  const nCalls = async (m) => page.evaluate((m) => window.__fp.calls.filter((c) => c.method === m).length, m);
  const callDone = async (m, before, timeout = 1800000) => {
    await page.waitForFunction(([m, n]) => window.__fp.calls.filter((c) => c.method === m).length > n, [m, before], { timeout, polling: 50 });
    await page.waitForSelector(".fp-progress", { state: "detached", timeout });
  };
  // click, then wait for the engine call `method` it starts to answer and its progress box to go, logging the box's
  // text meanwhile. Waiting for the call, not for the box to appear, adds no 5-s wait when the box has already
  // closed, and does not return early when it opens late.
  const opDone = async (method, click, timeout = 3 * 3600e3) => {
    const before = await nCalls(method);
    await click();
    let last = "";
    const poll = setInterval(async () => {
      const t = await page.$eval(".fp-progress", (e) => e.innerText.replace(/\s+/g, " ")).catch(() => "");
      if (t && t !== last) { last = t; log("  ", t.slice(0, 160)); }
    }, 15000);
    try { await callDone(method, before, timeout); } finally { clearInterval(poll); }
  };
  const step = async (name, fn) => { const t = Date.now(); const r = await fn(); out.steps[name] = Number(((Date.now() - t) / 1000).toFixed(1)); log(name, out.steps[name], "s"); return r; };
  const tab = async (name) => { await page.click(`.fp-tab:has-text("${name}")`); await page.waitForTimeout(300); };
  const toasts = async () => (await page.$$eval(".fp-toast", (els) => els.map((e) => e.textContent))).join(" | ");
  const shot = async (name) => { if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png` }); };
  const usage = async () => {
    const { usage } = await cdp.send("Storage.getUsageAndQuota", { origin: new URL(BASE).origin });
    return Math.round(usage / 1048576);
  };

  // base search
  await tab("Settings");
  await page.locator('label:has-text("Base search") textarea').fill(process.env.INDEX_SEARCH || "index=fortiprint_stress sourcetype=fortigate_traffic");
  if (process.env.SLICE_EVENTS) await page.locator('label:has-text("Events per Splunk search job") input').fill(process.env.SLICE_EVENTS);
  await page.click('button:has-text("Save")');
  await page.waitForTimeout(800);

  await tab("Data & baseline");
  const cards = page.locator(".fp-card");
  const base = cards.nth(0);
  await base.locator('label:has-text("Earliest") input').fill(epoch(bE));
  await base.locator('label:has-text("Latest") input').fill(epoch(bL));
  await step("baseline_splunk_load", () => opDone("loadSplunk", () => base.locator('button:has-text("Search Splunk")').click()));
  out.info.baseline_loaded = (await base.locator(".fp-kv").last().innerText()).replace(/\s+/g, " ");
  log(out.info.baseline_loaded);
  await step("baseline_build_and_save", () => opDone("buildBaseline", () => base.locator('button:has-text("Build baseline")').click()));
  out.info.idb_mb_after_baseline = await usage();
  await step("auto_tune", () => opDone("tune", () => cards.nth(1).locator('button:has-text("Auto-tune")').click()));
  out.info.tune = (await cards.nth(1).innerText()).replace(/\s+/g, " ").match(/suggested[^A]*/)?.[0];
  if (process.env.APPLY_TUNE !== "0") {
    await cards.nth(1).locator('button:has-text("Apply")').click();
    await page.waitForTimeout(800);
  }
  const live = cards.nth(2);
  await live.locator('label:has-text("Earliest") input').fill(epoch(lE));
  await live.locator('label:has-text("Latest") input').fill(epoch(lL));
  await step("live_splunk_load", () => opDone("loadSplunk", () => live.locator('button:has-text("Search Splunk")').click()));
  out.info.live_loaded = await toasts();
  await shot("s01-data");
  await step("detect_and_save", async () => { await opDone("detect", () => live.locator('button:has-text("Analyse")').click()); await page.waitForSelector(".fp-tile"); });
  out.info.idb_mb_after_run = await usage();
  await page.waitForTimeout(1000);
  await shot("s02-overview");
  out.info.tiles = await page.$$eval(".fp-tile", (els) => els.map((e) => e.innerText.replace(/\n/g, " ")));

  await step("anomalies_view", async () => { await tab("Anomalies"); await page.waitForSelector(".fp-table tbody tr"); });
  out.info.anomaly_rows = await page.$$eval(".fp-table tbody tr", (els) => els.length);
  await step("anomaly_detail", async () => { await page.click(".fp-table tbody tr:first-child"); await page.waitForSelector(".fp-pre"); });
  await shot("s03-anomalies");
  await step("graph_view", async () => { const n = await nCalls("graph"); await tab("Network graph"); await callDone("graph", n); await page.waitForSelector(".fp-graph canvas", { timeout: 120000 }); });
  await page.waitForTimeout(1500);
  await shot("s04-graph");
  await step("map_pca", async () => { const n = await nCalls("embeddingMap"); await tab("Embedding map"); await callDone("embeddingMap", n); });
  await page.waitForTimeout(1000);
  await shot("s05-map");
  await step("map_umap", async () => { const n = await nCalls("embeddingMap"); await page.click('.fp-seg button:has-text("UMAP")'); await callDone("embeddingMap", n); });
  await page.waitForTimeout(1000);
  await shot("s06-umap");
  await tab("Vector DB");
  await page.waitForSelector(".fp-tile");
  await step("vdb_query", async () => { await page.click('button:has-text("Search")'); await page.waitForTimeout(500); });
  out.info.vdb_query = await page.locator(".fp-card").nth(1).locator(".fp-small.fp-muted").first().textContent().catch(() => "?");
  await shot("s07-vdb");
  // what the engine answered (window.__fp is reset by the reload below)
  out.info.engine = await page.evaluate(() => ({ calls: window.__fp.calls, cfg_set: window.__fp.cfgSet, tune: window.__fp.tune, detect: window.__fp.detect }));

  await step("reload_from_indexeddb", async () => {
    await page.reload();
    await page.waitForSelector(".fp-header");
    await page.waitForFunction(() => [...document.querySelectorAll(".fp-pill")].some((e) => /baseline\s+[\d,]+ sessions/.test(e.textContent)), null, { timeout: 600000 });
  });
  out.info.after_reload = await page.$$eval(".fp-pill", (els) => els.map((e) => e.textContent).join(" / "));
  out.info.peak_renderer_rss_mb = Math.round(peakRss);
  out.info.errors = errors;
  clearInterval(rssTimer);
  console.log(JSON.stringify(out, null, 1));
  await browser.close();
})().catch((e) => { clearInterval(rssTimer); console.error("FAILED", e); console.log(JSON.stringify(out, null, 1)); process.exit(1); });
