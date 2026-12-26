// Synthetic demo logs from the Python generator, cached in the OS temp dir.
import { existsSync, mkdirSync, mkdtempSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";

export function demoDir() {
  const dir = process.env.FORTIPRINT_DEMO || join(tmpdir(), "fortiprint-demo-seed7");
  if (!existsSync(join(dir, "live.log"))) {
    // node --test runs the test files in parallel processes, so with no cache several generate the logs at once. Each
    // writes into a folder of its own and moves the finished files in (live.log, the "ready" mark, last): a test must
    // not read a log that another process is still rewriting in place (a truncated baseline.log failed a test).
    mkdirSync(dir, { recursive: true });
    const tmp = mkdtempSync(join(dir, ".synth-"));
    try {
      execFileSync("python3", ["-m", "fortiprint", "synth", "--out", tmp], { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
      for (const f of ["baseline.log", "live.log"]) renameSync(join(tmp, f), join(dir, f)); // same seed: the same bytes
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
  return dir;
}

const stamp = (t) => new Date(t * 1000).toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
/** One session aggregate (aggregate.js shape) of `entity` from `start`: 6 permitted flows to each [dst, service] peer. */
export function aggAt(entity, start, peers) {
  const edges = peers.map(([dst, service], i) => ({
    dst, service, internal: dst.startsWith("10."), flows: 6, blocked: 0, sent: 900 + 10 * i, rcvd: 2400, first: start + i,
    last: start + 250 + i, iv_mean: 50, iv_cv: 0.3 }));
  return { v: 2, session_id: `${entity}@${stamp(start)}`, entity, start, end: start + 250 + peers.length - 1,
           flows: 6 * peers.length, truncated: 0, burst: 1, edges };
}

/**
 * Sessions around the 24-hour session cap, from 2026-12-01 for `days` days: `servers` source IPs (10.30.0.x) with a
 * session at 09:00 UTC on 2-3 of their own peers and one starting `at` seconds after 00:00 UTC (a cap-boundary
 * session with the default idle gap) on a day-dependent mix of peers, so the midnight sessions resemble each other less.
 */
export function capAggs({ servers = 60, days = 2, at = 30, from = Date.UTC(2026, 11, 1) / 1000 } = {}) {
  const out = [];
  for (let d = 0; d < days; d++) {
    for (let s = 0; s < servers; s++) {
      const e = `10.30.0.${s + 1}`, own = [[`10.40.${s}.1`, "445/tcp"], [`10.40.${s}.2`, "389/tcp"], [`10.40.${s}.3`, "88/tcp"]];
      const day0 = from + d * 86400;
      out.push(aggAt(e, day0 + at, [own[d % 3], [`10.41.${(s + d) % 7}.9`, `${1433 + ((s * 3 + d) % 5)}/tcp`], [`52.1.${(s * d) % 11}.7`, "443/tcp"]]));
      out.push(aggAt(e, day0 + 9 * 3600 + s, own.slice(0, 2 + (s % 2))));
    }
  }
  return out.sort((a, b) => a.start - b.start || (a.entity < b.entity ? -1 : 1));
}
