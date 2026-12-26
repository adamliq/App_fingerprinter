// A watchdog for a test file that renders the page (test/forms.test.mjs), with the node:test hooks that feed it. Two kinds
// of hang get past node:test's own time limit on a test ({ timeout }):
// - a test that awaits a promise that never settles, with nothing else pending: node:test's limit is a timer that does not
//   keep the event loop alive, so the loop empties first, and node:test then cancels that test and every test after it at
//   once ("Promise resolution is still pending but the event loop has already resolved"): no test fails by name and the
//   tests after it never run. So while a test or the file's before hooks run, the heartbeat below keeps the loop alive (a
//   timer that is ref'd then, and unref'd between tests and once they have all ended): the limit fires, the test fails by
//   name ("test timed out after 30000ms"), and the file goes on with the next;
// - code that never lets the event loop run: an async retry that only ever awaits promises already settled (a view refused
//   and asking again at once, for ever, as the 040h mutations K3, F3g and B10 made it) keeps the microtask queue full, so
//   no timer on the file's thread fires, and the test file ran on at full speed until something killed it. The watchdog is
//   a worker thread with timers of its own:
//   - the file's thread counts a heartbeat every 200 ms; when it has not counted for stallMs, the watchdog says on stderr
//     which test runs, and through the inspector (which interrupts running code) calls the file's stop function on its
//     thread, which unmounts the pages the tests rendered (test/_dom.mjs closePages): the views' loops end, the loop runs
//     again, and node:test fails that test by name (an assertion, or its own time limit) and goes on with the next;
//   - if the thread still does not count graceMs later, or the tests have all ended and the file is still running doneMs
//     later (something they started runs on), or the file has run fileMs in all, the watchdog says so on stderr, naming
//     the test, and ends the file's process (SIGKILL): a test file never outlives its limit, and leaves nothing running.
// The worker is unref'd, and the heartbeat is unref'd outside tests: neither keeps the file running once its tests are done.
// test/watchdog.test.mjs runs a small test file wired by startWatchdog, in a process of its own, for both kinds.
import { after, afterEach, before, beforeEach } from "node:test";
import { Worker } from "node:worker_threads";

const WATCH = `
const { workerData } = require("node:worker_threads");
const inspector = require("node:inspector");
const { writeSync } = require("node:fs");
const { state, name, stallMs, graceMs, doneMs, fileMs, file } = workerData;
const t0 = Date.now();
const session = new inspector.Session();
session.connectToMainThread();
const current = () => {
  const end = name.indexOf(0);
  return new TextDecoder().decode(name.slice(0, end < 0 ? name.length : end)) || "(none: between tests)";
};
const say = (msg) => writeSync(2, "watchdog (" + file + "): " + msg + "\\n");
const end = (msg) => { say(msg + ": ending the test file"); process.kill(process.pid, "SIGKILL"); };
let last = Atomics.load(state, 0), since = Date.now(), stopped = 0, doneAt = 0;
setInterval(() => {
  const now = Date.now(), beat = Atomics.load(state, 0);
  if (beat !== last) { last = beat; since = now; stopped = 0; }
  if (Atomics.load(state, 1) && !doneAt) doneAt = now;
  if (now - t0 > fileMs) end("the file has run " + Math.round((now - t0) / 1000) + " s, its limit, during test \\"" + current() + "\\"");
  if (doneAt && now - doneAt > doneMs) end("the tests ended " + Math.round((now - doneAt) / 1000) + " s ago, but something they started still runs");
  if (!stopped && now - since > stallMs) {
    stopped = now;
    say("the event loop has not run for " + Math.round((now - since) / 1000) + " s, during test \\"" + current()
      + "\\" (its code never lets it run): unmounting the pages the tests rendered");
    session.post("Runtime.evaluate", { expression: "String(globalThis.__fpWatchdogStop?.())", returnByValue: true }, (err, r) => {
      if (err || r?.exceptionDetails) say("the stop function failed: " + (err?.message || r.exceptionDetails.text));
      else say("the stop function returned " + r?.result?.value);
    });
  } else if (stopped && now - stopped > graceMs) {
    end("test \\"" + current() + "\\" still keeps the event loop from running " + Math.round(graceMs / 1000) + " s after its pages were unmounted");
  }
}, 250);
`;

/**
 * Starts the watchdog for this test file and registers its node:test hooks on the file's root (call it at the top level,
 * before the file's own hooks): before, the before hooks are named; beforeEach, the test is named; afterEach, no test is
 * named and cleanup() runs; after, the tests have all ended. While a test or the before hooks run, the heartbeat keeps the
 * event loop alive, so node:test's time limits fire. stop: called on the file's thread when the event loop has not run for
 * stallMs (unmount the rendered pages). cleanup: called after each test (unmount the pages it left rendered).
 */
export function startWatchdog({ file, stop, cleanup = () => {}, stallMs = 10_000, graceMs = 10_000, doneMs = 30_000, fileMs = 600_000 }) {
  const state = new Int32Array(new SharedArrayBuffer(8)); // [heartbeat, tests done]
  const name = new Uint8Array(new SharedArrayBuffer(1024));
  globalThis.__fpWatchdogStop = stop;
  const worker = new Worker(WATCH, { eval: true, workerData: { state, name, stallMs, graceMs, doneMs, fileMs, file } });
  worker.unref();
  const beat = setInterval(() => Atomics.add(state, 0, 1), 200);
  beat.unref();
  const enc = new TextEncoder();
  // the test or hook now running ("" for none): the heartbeat keeps the event loop alive while one runs, and only then
  const running = (n) => {
    name.fill(0);
    name.set(enc.encode(n).subarray(0, name.length - 1));
    if (n) beat.ref(); else beat.unref();
  };
  before(() => running("(the file's before hooks)"));
  beforeEach((t) => running(t.name));
  afterEach(() => { running(""); cleanup(); });
  after(() => { running(""); Atomics.store(state, 1, 1); });
}
