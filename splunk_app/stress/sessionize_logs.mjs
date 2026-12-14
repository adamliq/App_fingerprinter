#!/usr/bin/env node
// FortiGate key=value logs (file, .gz, or "-" for stdin) -> SessionAgg JSON, the
// same IR the SPL produces, using the engine's own parser and sessionizer.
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
const src = process.argv[2] || "-";
const input = src === "-" ? process.stdin : src.endsWith(".gz") ? createReadStream(src).pipe(createGunzip()) : createReadStream(src);
const flows = [];
let lines = 0;
for await (const line of createInterface({ input, crlfDelay: Infinity })) {
  lines++;
  const f = line && parseLine(line);
  if (f) flows.push({ ts: f.ts, srcip: f.srcip, dstip: f.dstip, dstport: f.dstport, proto: f.proto, action: f.action,
                      sentbyte: f.sentbyte, rcvdbyte: f.rcvdbyte, service: f.service, blocked: f.blocked });
}
const aggs = sessionize(flows, cfg).map((s) => aggregate(s, cfg, nets));
process.stdout.write("[");
aggs.forEach((a, i) => process.stdout.write((i ? ",\n" : "") + JSON.stringify(a)));
process.stdout.write("]\n");
console.error(`${src}: ${lines} lines, ${flows.length} flows -> ${aggs.length} sessions from ${new Set(aggs.map((a) => a.entity)).size} hosts`);
