// The opt-in inbound scenario (`fortiprint synth --inbound`; the user's answer "full external rows") through the worker:
// the demo logs with inbound traffic from external source IPs, loaded with Settings -> Sources "all", and the Threat IPs
// rows of the four kinds of external source the generator plants (its truth.json): (a) two scanners and (b) a brute-force-
// like burst, new; (c) returning clients of the published service; (d) a new client in the /24 of a baseline client. With a
// baseline built from internal source IPs only, every external source is outside the baseline's scope and out of the New
// tile. tests/test_inbound.py checks the generated lines themselves against the truth.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { EngineHost } from "../src/worker/host.js";

/** The seed-7 demo logs with the inbound scenario, cached in the OS temp dir (as _demo.mjs's demoDir: each process writes
 * into a folder of its own and moves the finished files in, truth.json last). */
function inboundDir() {
  const dir = process.env.FORTIPRINT_DEMO_INBOUND || join(tmpdir(), "fortiprint-demo-seed7-inbound");
  if (!existsSync(join(dir, "truth.json"))) {
    mkdirSync(dir, { recursive: true });
    const tmp = mkdtempSync(join(dir, ".synth-"));
    try {
      execFileSync("python3", ["-m", "fortiprint", "synth", "--inbound", "--out", tmp], { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
      for (const f of ["baseline.log", "live.log", "truth.json"]) renameSync(join(tmp, f), join(dir, f));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
  return dir;
}

const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };

/** The inbound demo through a worker: the baseline cut with Sources `baseSources`, the live day with Sources "all". */
async function inboundRun(baseSources, dbName) {
  const D = inboundDir();
  const truth = JSON.parse(readFileSync(join(D, "truth.json"), "utf8"));
  const host = new EngineHost(() => {});
  await host.call("init", { dbName });
  await host.call("setConfig", { cfg: { sources: baseSources } });
  await host.call("loadFiles", { purpose: "baseline", files: [file(join(D, "baseline.log"))] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("setConfig", { cfg: { sources: "all" } });
  await host.call("loadFiles", { purpose: "live", files: [file(join(D, "live.log"))] });
  const { run } = await host.call("detect", { learn: false });
  const rows = new Map((await host.call("threatSources", { scope: "external", show: "all" })).rows.map((r) => [r.ip, r]));
  return { host, run, truth, rows, scenarios: truth.inbound.scenarios };
}
const kinds = (scenarios, k) => scenarios.filter((s) => s.kind === k).flatMap((s) => s.hosts);

test("inbound demo, Sources all for the baseline and the live day: the four kinds of external source get their baseline classes", async () => {
  const { host, run, rows, scenarios } = await inboundRun("all", "inbound-all");
  assert.equal(run.source_baseline_params.sources, "all");
  // the external rows are the live day's external source IPs, each in the class its truth gives
  assert.deepEqual([...rows.keys()].sort(), scenarios.flatMap((s) => s.hosts).sort());
  for (const s of scenarios) for (const ip of s.hosts) assert.equal(rows.get(ip).baseline.class, s.baseline_class, `${s.name} ${ip}`);
  assert.deepEqual(kinds(scenarios, "a").map((ip) => rows.get(ip).baseline.class), ["new", "new"]);
  assert.deepEqual(kinds(scenarios, "b").map((ip) => rows.get(ip).baseline.class), ["new"]);
  assert.deepEqual(kinds(scenarios, "c").map((ip) => rows.get(ip).baseline.class), ["returning", "returning"]);
  assert.deepEqual(kinds(scenarios, "d").map((ip) => rows.get(ip).baseline.class), ["new_in_known_net"]);
  // the New tile of the External scope counts (a), (b) and (d); its note the returning ones
  const ext = await host.call("threatSummary", { scope: "external" });
  assert.deepEqual(ext.tiles.new, { value: 4, new: 3, new_in_known_net: 1, returning: 2, thin_history: 0, out_of_scope: 0 });
  assert.equal(ext.tiles.sources.value, 6);
  assert.equal(ext.notes.baseline_sources, "all");
  assert.equal(ext.notes.default_scope, "all");
  // Show New lists exactly those four in every scope that holds them
  for (const scope of ["external", "all"]) {
    const page = await host.call("threatSources", { scope, show: "new" });
    assert.deepEqual(page.rows.map((r) => r.ip).sort(), [...kinds(scenarios, "a"), ...kinds(scenarios, "b"), ...kinds(scenarios, "d")].sort(), scope);
  }
  // the scopes: 50 internal source IPs (all returning), the 6 external ones
  const totals = {};
  for (const scope of ["internal", "external", "all"]) totals[scope] = (await host.call("threatSources", { scope, show: "all" })).total;
  assert.deepEqual(totals, { internal: 50, external: 6, all: 56 });
  // the inbound figures of the External columns, as the truth counts them
  for (const s of scenarios.filter((x) => x.hosts.length === 1)) {
    const r = rows.get(s.hosts[0]);
    assert.deepEqual([r.flows, r.permitted, r.blocked, r.peers_int, r.services], [s.flows, s.permitted, s.denied, s.targets, s.services.length], s.name);
  }
  const brute = rows.get(kinds(scenarios, "b")[0]);
  assert.deepEqual(brute.permitted_after_block, { sessions: 1, ...scenarios.find((s) => s.kind === "b").permitted_after_block });
  // a returning client's panel says so
  const p = await host.call("threatSource", { ip: kinds(scenarios, "c")[0] });
  assert.equal(p.row.baseline.class, "returning");
  assert.ok(p.row.baseline.sessions >= 3);
});

test("inbound demo, a baseline of internal source IPs and Sources all for the live day: every external source is outside the baseline's scope, never new", async () => {
  const { host, run, rows, scenarios } = await inboundRun("internal", "inbound-internal");
  assert.equal(run.source_baseline_params.sources, "internal");
  assert.deepEqual([...rows.keys()].sort(), scenarios.flatMap((s) => s.hosts).sort());
  for (const [ip, r] of rows) assert.equal(r.baseline.class, "out_of_scope", ip);
  for (const scope of ["external", "all"]) {
    const s = await host.call("threatSummary", { scope });
    assert.equal(s.notes.baseline_sources, "internal");
    // not counted as new: the tile counts the internal new source IPs only (none: all 50 are returning)
    assert.equal(s.tiles.new.value, 0, scope);
    assert.equal(s.tiles.new.out_of_scope, 6, scope);
    assert.equal((await host.call("threatSources", { scope, show: "new" })).total, 0, scope);
  }
  const p = await host.call("threatSource", { ip: kinds(scenarios, "a")[0] });
  assert.equal(p.row.baseline.class, "out_of_scope");
  assert.equal(p.row.baseline.sessions, 0);
});
