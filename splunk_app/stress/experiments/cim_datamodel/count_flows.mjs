// Count how many lines on stdin the engine's own parser keeps as flows, and how many it marks blocked.
import { createInterface } from "node:readline";
const root = process.argv[2];
const { parseLine } = await import(`${root}/src/engine/parser.js`);
let lines = 0, flows = 0, blocked = 0, frac = 0; const acts = {};
for await (const l of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  lines++; const f = l && parseLine(l); if (!f) continue;
  flows++; blocked += f.blocked ? 1 : 0; if (f.ts % 1 !== 0) frac++; acts[f.action] = (acts[f.action] || 0) + 1;
}
console.log(JSON.stringify({ lines, flows, blocked, subsecond_ts: frac, actions: acts }));
