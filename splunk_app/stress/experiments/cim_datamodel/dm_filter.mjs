#!/usr/bin/env node
// Line-rewriting filter between stress/gen.mjs and stress/sessionize_logs.mjs.
// Emulates what FortiPrint would see if it read FortiGate traffic through the
// CIM Network_Traffic data model with tstats instead of raw events.
//
//   gen.mjs ... --out /dev/stdout | node dm_filter.mjs [flags] | node sessionize_logs.mjs -
//
// Flags (any combination; none = pass-through):
//   --stats-as-flows    statistics logs (logid 20) and session-start logs (action=start) stay
//                       in as flows: All_Traffic has no logid, and the add-on maps start and
//                       the statistics logs' "accept" to action=allowed. Rewrites logid 20 ->
//                       13 and action start -> allowed so the engine parser keeps them.
//   --cim-action        FortiOS action -> the add-on's CIM action (ftnt_action_info.csv,
//                       add-on 1.6.9 copy): accept/close/ip-conn/... -> allowed,
//                       deny/... -> blocked, timeout -> teardown, unknown -> "" (null).
//                       Start logs are left as "start" unless --stats-as-flows is also set,
//                       so this flag can be measured on its own.
//   --floor-time        eventtime floored to whole seconds (tstats / summary _time).
//   --delta-bytes       bytes as the add-on maps them: bytes_out = coalesce(sentdelta, sentbyte).
//                       A statistics log's delta is its own cumulative count (first interval);
//                       the close log that follows it carries only the remainder.
//   --timeout-as-ipconn raw FortiOS variant: failed connection attempts logged as ip-conn
//                       instead of timeout (the generator only writes timeout).
// Counters go to stderr as one JSON line.
import { createInterface } from "node:readline";

const flags = new Set(process.argv.slice(2));
const known = ["--stats-as-flows", "--cim-action", "--floor-time", "--delta-bytes", "--timeout-as-ipconn"];
for (const f of flags) if (!known.includes(f)) { console.error(`unknown flag ${f}`); process.exit(2); }
const STATS = flags.has("--stats-as-flows"), CIM = flags.has("--cim-action"), FLOOR = flags.has("--floor-time");
const DELTA = flags.has("--delta-bytes"), IPCONN = flags.has("--timeout-as-ipconn");

const CIM_ACTION = new Map();
for (const a of ["accept", "close", "dns", "ip-conn", "server-rst", "client-rst", "start", "allow", "allowed", "pass",
  "passthrough", "log-only", "detected"]) CIM_ACTION.set(a, "allowed");
for (const a of ["deny", "block", "blocked", "dropped", "clear_session"]) CIM_ACTION.set(a, "blocked");
CIM_ACTION.set("timeout", "teardown");
for (const a of ["monitored", "analytics"]) CIM_ACTION.set(a, "deferred");

const c = { lines_in: 0, lines_out: 0, stat_lines: 0, start_lines: 0, stat_to_flow: 0, start_to_flow: 0,
  timeout_to_ipconn: 0, action_map: {}, floored: 0, delta_paired: 0, delta_bytes_moved_sent: 0, delta_bytes_moved_rcvd: 0,
  delta_unpaired_stat: 0 };

const RE_LOGID = /\blogid="(\d+)"/, RE_ACTION = /\baction="([^"]*)"/, RE_EV = /\beventtime=(\d+)/;
const RE_SB = /\bsentbyte=(\d+)/, RE_RB = /\brcvdbyte=(\d+)/;
const RE_KEY = /\bsrcip=(\S+) .*?\bdstip=(\S+) dstport=(\d+) .*?\bproto=(\d+)/;
const keyOf = (l) => { const m = RE_KEY.exec(l); return m ? `${m[1]}|${m[2]}|${m[3]}|${m[4]}` : null; };

/** Per-line rewrites other than --delta-bytes (which needs the next line). */
function rewrite(l) {
  const logid = Number(RE_LOGID.exec(l)?.[1] ?? -1);
  let action = RE_ACTION.exec(l)?.[1];
  if (logid === 20) c.stat_lines++;
  if (action === "start") c.start_lines++;
  if (IPCONN && action === "timeout") { l = l.replace(RE_ACTION, 'action="ip-conn"'); action = "ip-conn"; c.timeout_to_ipconn++; }
  if (STATS && logid === 20) { l = l.replace(RE_LOGID, 'logid="0000000013"'); c.stat_to_flow++; }
  if (STATS && action === "start") { l = l.replace(RE_ACTION, 'action="allowed"'); action = "allowed"; c.start_to_flow++; }
  if (CIM && action !== undefined && action !== "start") {
    const to = CIM_ACTION.get(action.toLowerCase()) ?? "";
    const k = `${action}->${to || "null"}`;
    c.action_map[k] = (c.action_map[k] || 0) + 1;
    l = l.replace(RE_ACTION, `action="${to}"`);
  }
  if (FLOOR) {
    l = l.replace(RE_EV, (_, ev) => {
      c.floored++;
      const n = Number(ev);
      const scale = n > 1e17 ? 9 : n > 1e14 ? 6 : n > 1e11 ? 3 : 0; // same unit rule as parser.timestampOf
      return `eventtime=${scale ? ev.slice(0, ev.length - scale) + "0".repeat(scale) : ev}`;
    });
  }
  return l;
}

let out = [], held = null;
const emit = async (l) => {
  out.push(l); c.lines_out++;
  if (out.length >= 20000) {
    const ok = process.stdout.write(out.join("\n") + "\n"); out = [];
    if (!ok) await new Promise((r) => process.stdout.once("drain", r));
  }
};

for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  if (!line) continue;
  c.lines_in++;
  if (!DELTA) { await emit(rewrite(line)); continue; }
  // --delta-bytes: the generator writes a flow's statistics log right after its close log
  // (same src/dst/port/proto). Move the statistics interval's bytes off the close log.
  if (held !== null && /\blogid="0+20"/.test(line)) {
    if (keyOf(held) === keyOf(line) && /\blogid="0+13"/.test(held)) {
      const hs = Number(RE_SB.exec(held)[1]), hr = Number(RE_RB.exec(held)[1]);
      const ss = Number(RE_SB.exec(line)[1]), sr = Number(RE_RB.exec(line)[1]);
      held = held.replace(RE_SB, `sentbyte=${Math.max(0, hs - ss)}`).replace(RE_RB, `rcvdbyte=${Math.max(0, hr - sr)}`);
      c.delta_paired++; c.delta_bytes_moved_sent += Math.min(hs, ss); c.delta_bytes_moved_rcvd += Math.min(hr, sr);
    } else c.delta_unpaired_stat++;
  }
  if (held !== null) await emit(rewrite(held));
  held = line;
}
if (held !== null) await emit(rewrite(held));
if (out.length) process.stdout.write(out.join("\n") + "\n");
console.error(JSON.stringify({ filter: [...flags], ...c }));
