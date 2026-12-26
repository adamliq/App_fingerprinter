// test/_watchdog.mjs as test/forms.test.mjs uses it: each test here writes a small test file wired by startWatchdog and runs
// it as npm test runs a test file (node --test, which runs the file in a process of its own), and reads node:test's TAP
// report of it. A hang of either kind must fail a named test and let the next test run: a test that awaits a promise that
// never settles (node:test's own limit, which fires only while the heartbeat keeps the event loop alive), and a test whose
// code never lets the event loop run (the watchdog's stop, through the inspector). A file whose tests are done ends by
// itself; one that leaves something running, or never lets its loop run again, is ended by the watchdog.
// Each small file runs in a process group of its own with a hard time limit, and the whole group is killed after it (and if
// this file exits first); the small file's own watchdog also ends it after fileMs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const WATCHDOG = new URL("./_watchdog.mjs", import.meta.url).href;
const LIMIT = { timeout: 60_000 };

const groups = new Set();
const killGroup = (pgid) => { try { process.kill(-pgid, "SIGKILL"); } catch { /* already gone */ } };
process.on("exit", () => { for (const g of groups) killGroup(g); });

/**
 * Runs `body` as a test file wired by startWatchdog(options), with node --test's own args (a name pattern):
 * { code, signal, out (stdout and stderr), seconds, results }.
 */
async function runFile(body, options, { args = [], limitMs = 30_000 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "fp-watchdog-test-"));
  const src = `import { test, before } from "node:test";
import assert from "node:assert/strict";
import { startWatchdog } from ${JSON.stringify(WATCHDOG)};
let stops = 0;
startWatchdog({ file: "small file", stop: () => ++stops, fileMs: 20_000, ...${JSON.stringify(options)} });
${body}
`;
  writeFileSync(join(dir, "small.test.mjs"), src);
  // node --test does not run files when it finds itself inside a test file (NODE_TEST_CONTEXT): run it as from a shell
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const t0 = Date.now();
  const child = spawn(process.execPath, ["--test", "--test-reporter=tap", ...args, "small.test.mjs"], { cwd: dir, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  groups.add(child.pid);
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  child.stderr.on("data", (d) => { out += d; });
  const limit = setTimeout(() => killGroup(child.pid), limitMs);
  try {
    const [code, signal] = await new Promise((resolve) => child.on("close", (c, s) => resolve([c, s])));
    return { code, signal, out, seconds: (Date.now() - t0) / 1000, results: tap(out) };
  } finally {
    clearTimeout(limit);
    killGroup(child.pid);
    groups.delete(child.pid);
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The top-level results of a TAP report: [{ name, ok, failureType, error }]. */
function tap(out) {
  const lines = out.split("\n"), results = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(not )?ok \d+ - (.*?)(?: # .*)?$/.exec(lines[i]);
    if (!m) continue;
    const r = { name: m[2], ok: !m[1], failureType: null, error: null };
    for (let j = i + 1; j < lines.length && !/^(not )?ok \d+ - /.test(lines[j]); j++) {
      const f = /^\s+failureType: '?([^']*)'?$/.exec(lines[j]);
      if (f && !r.failureType) r.failureType = f[1];
      const e = /^\s+error: (.*)$/.exec(lines[j]);
      if (e && !r.error) r.error = e[1].trim();
    }
    results.push(r);
  }
  return results;
}
const brief = (r) => r.results.map(({ name, ok, failureType }) => [name, ok, failureType]);

test("watchdog: a test that awaits a promise that never settles fails by name at its time limit, and the next test runs", LIMIT, async () => {
  // with nothing else pending, node:test would cancel this test and the next at once ("cancelledByParent"), failing none
  const r = await runFile(`
test("waits for ever", { timeout: 1000 }, () => new Promise(() => {}));
test("runs after it", () => {});
`, { doneMs: 20_000 });
  assert.deepEqual(brief(r), [["waits for ever", false, "testTimeoutFailure"], ["runs after it", true, null]], r.out);
  assert.equal(r.results[0].error, "'test timed out after 1000ms'", r.out);
  assert.equal(r.code, 1, r.out);
  assert.doesNotMatch(r.out, /ending the test file/, r.out);
});

test("watchdog: a before hook that awaits a promise that never settles fails the tests by name at its time limit", LIMIT, async () => {
  const r = await runFile(`
before(() => new Promise(() => {}), { timeout: 1000 });
test("first", () => {});
test("second", () => {});
`, { doneMs: 20_000 });
  assert.deepEqual(brief(r), [["first", false, "hookFailed"], ["second", false, "hookFailed"]], r.out);
  assert.equal(r.code, 1, r.out);
  assert.doesNotMatch(r.out, /ending the test file/, r.out);
});

test("watchdog: a file whose tests are done ends by itself, not kept running by the heartbeat; so does one whose tests are all filtered out", LIMIT, async () => {
  // the watchdog would end a file still running 5 s after its tests (doneMs), failing it
  const body = `
before(() => console.log("# the file's before hook ran"));
test("passes", async () => { await new Promise((ok) => setTimeout(ok, 300)); });
test("passes too", () => {});
`;
  const r = await runFile(body, { doneMs: 5_000 });
  assert.deepEqual(brief(r), [["passes", true, null], ["passes too", true, null]], r.out);
  assert.equal(r.code, 0, r.out);
  assert.equal(r.signal, null, r.out);
  assert.doesNotMatch(r.out, /watchdog \(small file\)/, r.out);
  // no test runs, so no afterEach: the before hooks still run (the heartbeat kept the loop alive), and the after hook ends that
  const none = await runFile(body, { doneMs: 5_000 }, { args: ["--test-name-pattern=^no such test$"] });
  assert.ok(none.results.every((x) => x.ok) && !none.results.some((x) => /passes/.test(x.name)), none.out); // the file alone, passed
  assert.match(none.out, /the file's before hook ran/, none.out);
  assert.equal(none.code, 0, none.out);
  assert.doesNotMatch(none.out, /watchdog \(small file\)/, none.out);
});

test("watchdog: a test whose code never lets the event loop run is stopped, fails by name, and the next test runs", LIMIT, async () => {
  // a loop of promises already settled, which ends once the stop function has run (as closePages ends a view's loop)
  const r = await runFile(`
test("loops on settled promises", { timeout: 15_000 }, async () => {
  while (!stops) await null;
  assert.fail("stopped by the watchdog");
});
test("runs after it", () => {});
`, { stallMs: 1500, graceMs: 5000, doneMs: 20_000 });
  assert.deepEqual(brief(r), [["loops on settled promises", false, "testCodeFailure"], ["runs after it", true, null]], r.out);
  assert.match(r.results[0].error, /stopped by the watchdog/, r.out);
  assert.match(r.out, /watchdog \(small file\): the event loop has not run for \d+ s, during test "loops on settled promises"/, r.out);
  assert.match(r.out, /watchdog \(small file\): the stop function returned 1/, r.out);
  assert.doesNotMatch(r.out, /ending the test file/, r.out);
  assert.equal(r.code, 1, r.out);
});

test("watchdog: a test that still never lets the event loop run after its stop, or a timer left running after the tests, ends the file", LIMIT, async () => {
  const spin = await runFile(`
test("never lets the loop run", () => { for (;;); });
test("not reached", () => {});
`, { stallMs: 1000, graceMs: 1000, doneMs: 20_000 });
  assert.match(spin.out, /test "never lets the loop run" still keeps the event loop from running 1 s after its pages were unmounted: ending the test file/, spin.out);
  assert.equal(spin.code, 1, spin.out);
  assert.ok(spin.seconds < 15, `${spin.seconds} s`);
  const left = await runFile(`
test("leaves a timer running", () => { setInterval(() => {}, 1000); });
`, { doneMs: 1500 });
  assert.deepEqual(brief(left).slice(0, 1), [["leaves a timer running", true, null]], left.out);
  assert.match(left.out, /the tests ended \d+ s ago, but something they started still runs: ending the test file/, left.out);
  assert.equal(left.code, 1, left.out);
  assert.ok(left.seconds < 15, `${left.seconds} s`);
});
