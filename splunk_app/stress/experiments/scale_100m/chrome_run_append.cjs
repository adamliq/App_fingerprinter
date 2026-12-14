// node chrome_run.cjs <replicas> <backend idb|sink> <out.json> [live]
const http = require("node:http"), fs = require("node:fs"), path = require("node:path");
const { chromium } = require("playwright");
const [R = "1", backend = "idb", out = "chrome.json", live = "2000", days = "02,03,04,05,06"] = process.argv.slice(2);
const ROOTS = { "/pages/": path.resolve(__dirname, "../../../fortiprint/appserver/static/pages") + "/",
  "/data/": path.resolve(process.env.FP_DATA || "big") + "/", "/h/": __dirname + "/" };
const TYPES = { ".mjs": "text/javascript", ".js": "text/javascript", ".json": "application/json", ".html": "text/html" };
const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  const root = Object.keys(ROOTS).find((p) => u.pathname.startsWith(p));
  if (!root) { res.writeHead(404); res.end(); return; }
  const f = path.join(ROOTS[root], path.normalize(u.pathname.slice(root.length)).replace(/^(\.\.[/\\])+/, ""));
  if (!f.startsWith(ROOTS[root]) || !fs.existsSync(f)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": TYPES[path.extname(f)] || "application/octet-stream", "content-length": fs.statSync(f).size });
  fs.createReadStream(f).pipe(res);
});
(async () => {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const profile = fs.mkdtempSync(path.join(__dirname, "profile-"));
  const logf = fs.openSync(out.replace(/\.json$/, ".log"), "w");
  const t0 = Date.now();
  let ctx, code = 0;
  try {
    ctx = await chromium.launchPersistentContext(profile, { headless: true, args: ["--js-flags=--expose-gc", "--enable-precise-memory-info"] });
    const page = await ctx.newPage();
    const cdp = await ctx.newCDPSession(page);
    const MB = (b) => Math.round(b / 1048576);
    let peak = 0, peakBacking = 0, sampling = true;
    (async () => { // peak V8 heap in use (garbage included), sampled from outside
      while (sampling) {
        try { const u = await cdp.send("Runtime.getHeapUsage"); peak = Math.max(peak, u.usedSize); peakBacking = Math.max(peakBacking, u.backingStorageSize || 0); } catch { /* page busy or gone */ }
        await new Promise((r) => setTimeout(r, 250));
      }
    })();
    await page.exposeFunction("cdpProbe", async () => {
      const t = Date.now();
      await cdp.send("HeapProfiler.collectGarbage");
      await new Promise((r) => setTimeout(r, 300)); // external strings are released after the GC
      await cdp.send("HeapProfiler.collectGarbage");
      const u = await cdp.send("Runtime.getHeapUsage");
      return { live_heap_mb: MB(u.usedSize), heap_total_mb: MB(u.totalSize), backing_store_mb: MB(u.backingStorageSize || 0),
               peak_heap_used_mb_so_far: MB(peak), probe_ms: Date.now() - t };
    });
    page.on("console", (m) => fs.writeSync(logf, `${((Date.now() - t0) / 1000).toFixed(1)} ${m.text()}\n`));
    page.on("crash", () => fs.writeSync(logf, `${((Date.now() - t0) / 1000).toFixed(1)} PAGE CRASHED\n`));
    page.setDefaultTimeout(0);
    await page.goto(`http://127.0.0.1:${port}/h/harness_append.html`);
    await page.waitForFunction(() => window.ready === true);
    const rep = await page.evaluate((p) => window.runScale(p), { replicas: Number(R), backend, live: Number(live), days: days.split(",") });
    sampling = false;
    rep.peak_heap_used_mb = MB(peak); rep.peak_backing_store_mb = MB(peakBacking);
    fs.writeFileSync(out, JSON.stringify(rep, null, 1));
  } catch (e) {
    fs.writeSync(logf, `ERROR ${e && e.stack || e}\n`); code = 2;
  } finally {
    try { await ctx?.close(); } catch {}
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
    fs.writeSync(logf, `wall ${((Date.now() - t0) / 1000).toFixed(1)}s exit ${code}\n`);
    process.exit(code);
  }
})();
