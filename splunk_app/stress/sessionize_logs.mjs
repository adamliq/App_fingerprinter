#!/usr/bin/env node
// FortiGate key=value logs (files, .gz, or "-" for stdin) -> SessionAgg JSON, the
// same IR the SPL produces, using the engine's own parser and sessionizer with the
// app's default settings (session cap included). Several files are sessionized
// together, so sessions that cross from one day's file into the next come out whole.
// Lets the engine be stress-tested at host counts a test Splunk cannot hold:
//
//   node stress/gen.mjs --day 2026-11-02 --hosts 20000 --events 10000000 --out /dev/stdout \
//     | node --max-old-space-size=10000 stress/sessionize_logs.mjs - > d1.aggs.json
import { createReadStream } from "node:fs";
import { createGunzip } from "node:zlib";
import { createInterface } from "node:readline";
import { makeConfig, parseLine, sessionize, aggregate, NetClassifier } from "../src/engine/index.js";

const cfg = makeConfig({});
const nets = new NetClassifier(cfg.internal_nets);
const srcs = process.argv.length > 2 ? process.argv.slice(2) : ["-"];
const src = srcs.join(" ");
const flows = [];
let lines = 0;
for (const one of srcs) {
  const input = one === "-" ? process.stdin : one.endsWith(".gz") ? createReadStream(one).pipe(createGunzip()) : createReadStream(one);
  for await (const line of createInterface({ input, crlfDelay: Infinity })) {
    lines++;
    const f = line && parseLine(line);
    if (f) flows.push({ ts: f.ts, srcip: f.srcip, dstip: f.dstip, dstport: f.dstport, proto: f.proto, action: f.action,
                        sentbyte: f.sentbyte, rcvdbyte: f.rcvdbyte, service: f.service, blocked: f.blocked });
  }
}
const aggs = sessionize(flows, cfg).map((s) => aggregate(s, cfg, nets));
process.stdout.write("[");
aggs.forEach((a, i) => process.stdout.write((i ? ",\n" : "") + JSON.stringify(a)));
process.stdout.write("]\n");
console.error(`${src}: ${lines} lines, ${flows.length} flows -> ${aggs.length} sessions from ${new Set(aggs.map((a) => a.entity)).size} hosts`);
