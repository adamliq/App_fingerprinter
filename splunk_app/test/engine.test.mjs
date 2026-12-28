import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { subnetOf, NetClassifier, parseLine, pyFixed, pyRound, tokenHash, makeConfig, parseText, sessionize, aggregate,
         buildBaseline, detect, HashingEmbedder, FlatIndex, analyseAll, tune,
         sanitizeConfigWithNotes, sanitizeConfig, validateConfig, validateKeys, validateCross, serviceOf,
         ProfileStore, ipv4Int, edgeTable, edgeSequence, fingerprintAgg, AUTH_SERVICES, DEFAULT_CONFIG,
         annotateAnomaly, heuristicAnalysis, buildPrompt, cidrEntry, internalNet, parseIP, SYSTEM_PROMPT, CONTEXT, LEVEL_RANK,
         parseApprovedSources, parseAssetRoles, formatApprovedSources, formatAssetRoles, LIST_LIMITS,
         capBoundary, capTuneNote, appliedThresholds, patternMatches, patternSummary, approvedOnDay, notFlaggedMatches, PATTERNS, PATTERN_SIGNAL_KINDS,
         CATALOGUE } from "../src/engine/index.js";
import { SparseVectorStore } from "../src/vdb/sparse.js";
import { rowsToAggs, EdgeRowAssembler } from "../src/splunk/rows.js";
import { demoDir, capAggs, aggAt } from "./_demo.mjs";

test("subnetOf matches Python ipaddress formatting", () => {
  // with spaces around it an address is none (Python's ip_address refuses it): not internal, its own neighbourhood
  const cases = ["10.1.2.3", "2001:db8:0:0:1::5", "fe80::1", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", "::1", "::ffff:10.1.2.3", "not-an-ip",
                 " 10.1.2.3", "10.1.2.3 ", "\t10.1.2.3", " fe80::1", "10.1.2.3\n"];
  const py = JSON.parse(execFileSync("python3", ["-c", `
import json,sys
sys.path.insert(0, "..")
from fortiprint.config import subnet_of, NetClassifier, DEFAULT_INTERNAL
cs = ${JSON.stringify(cases)}
nc = NetClassifier(DEFAULT_INTERNAL)
print(json.dumps([[subnet_of(c), nc.is_internal(c)] for c in cs]))`]).toString());
  const nc = new NetClassifier(makeConfig().internal_nets);
  assert.deepEqual(cases.map((c) => [subnetOf(c), nc.isInternal(c)]), py);
  // so a padded source IP (a quoted log field) gets no session while sources is "internal"
  const flows = parseText('eventtime=1796983200 srcip=" 10.1.2.3" dstip=10.10.0.20 dstport=445 proto=6 action=accept\n');
  assert.equal(flows[0].srcip, " 10.1.2.3");
  assert.deepEqual(sessionize(flows, makeConfig({ min_flows: 1 })), []);
  assert.deepEqual(sessionize(flows, makeConfig({ min_flows: 1, sources: "all" })).map((x) => x.entity), [" 10.1.2.3"]);
});

test("internal networks: one CIDR rule for the config check and the classifier; a range it refuses is never misread", () => {
  // the release review's cases: an octet over 255, prefix lengths past 32 (the classifier used to read /33 as one address
  // and /999 as none), and the padding, netmask and zone-id forms only Python's ip_network reads
  const bad = ["192.168.1.256/24", "10.0.0.0/33", "10.0.0.0/999", "fd00::/129", " 10.0.0.0/8", "10.0.0.0/8\n", "10.0.0.0/255.0.0.0",
    "fe80::1%eth0/64", "10.0.0.0/", "10.0.0.0/+8", "lan", "", 7, null];
  for (const n of bad) {
    assert.equal(internalNet(n), null, JSON.stringify(n));
    assert.deepEqual(validateKeys(makeConfig({ internal_nets: ["10.0.0.0/8", n] })), ["internal_nets must be a list of CIDR strings"], JSON.stringify(n));
    if (typeof n === "string") assert.throws(() => new NetClassifier([n]), { message: `bad CIDR ${n}` });
  }
  assert.deepEqual(validateKeys(makeConfig({ internal_nets: "10.0.0.0/8" })), ["internal_nets must be a list of CIDR strings"]);
  // accepted: ranges, single addresses, odd but valid lengths; the classifier reads them as Python does (tests/test_js_parity.py)
  for (const n of ["10.0.0.0/8", "10.1.2.3", "10.0.0.0/32", "10.0.0.0/0", "::/0", "fd00::/128", "fd00::1", "10.0.0.0/08"]) {
    assert.ok(internalNet(n), n);
    assert.deepEqual(validateKeys(makeConfig({ internal_nets: [n] })), [], n);
  }
  const nc = new NetClassifier(["10.0.0.0/32", "fd00::/127"]);
  assert.deepEqual(["10.0.0.0", "10.0.0.1", "fd00::", "fd00::1", "fd00::2"].map((ip) => nc.isInternal(ip)), [true, false, true, true, false]);
  // a stored config with one says so and falls back to the default networks (never silently)
  const { cfg, notes } = sanitizeConfigWithNotes({ internal_nets: ["10.0.0.0/8", "10.0.0.0/33"], window: 600 });
  assert.deepEqual([cfg.internal_nets, cfg.window], [DEFAULT_CONFIG.internal_nets, 600]);
  assert.deepEqual(notes, ["internal_nets: the stored internal networks include one that is not a CIDR range, so the default ones are used (Settings → Internal networks)."]);
  assert.deepEqual(sanitizeConfigWithNotes({ internal_nets: ["10.0.0.0/8"] }), { cfg: makeConfig({ internal_nets: ["10.0.0.0/8"] }), notes: [] });
});

test("python-compatible rounding", () => {
  assert.equal(pyFixed(2.5, 0), "2");
  assert.equal(pyFixed(3.5, 0), "4");
  assert.equal(pyFixed(0.125, 2), "0.12");
  assert.equal(pyFixed(1.005, 2), "1.00"); // binary value is below the tie
  assert.equal(pyFixed(59.99, 0), "60");
});

test("python-compatible rounding when x * 10^d lands on a tie that x is not (ratios at 3 decimals)", () => {
  // 5160 / 16000 is stored just above 0.3225, but 0.3225 * 1000 === 322.5 in floating point
  assert.equal(pyRound(5160 / 16000, 3), 0.323);
  assert.equal(pyRound(3420 / 4800, 3), 0.713);
  const pairs = [];
  for (let a = 1; a <= 160; a++) for (const b of [8, 16, 40, 80, 400, 800, 1600, 4800, 8000, 16000]) pairs.push([a * 37, b]);
  const py = JSON.parse(execFileSync("python3", ["-c", `
import json
ps = ${JSON.stringify(pairs)}
print(json.dumps([[round(a / b, 3), f"{a / b:.2f}", f"{100 * a / b:.0f}"] for a, b in ps]))`]).toString());
  assert.deepEqual(pairs.map(([a, b]) => [pyRound(a / b, 3), pyFixed(a / b, 2), pyFixed((100 * a) / b, 0)]), py);
});

test("token hash is stable", () => {
  assert.equal(tokenHash("svc:443/tcp"), tokenHash("svc:443/tcp"));
  const py = Number(execFileSync("python3", ["-c", "import sys; sys.path.insert(0,'..'); from fortiprint.embed import token_hash; print(token_hash('svc:443/tcp'))"]).toString());
  assert.equal(tokenHash("svc:443/tcp"), py);
});

test("kv parser handles quoted values and nanosecond eventtime", () => {
  const f = parseLine('date=2026-12-10 time=09:12:01 eventtime=1796893921000000000 type="traffic" srcip=10.0.0.1 dstip=10.0.0.2 dstport=445 proto=6 action="deny" msg="a \\"quoted\\" value"');
  assert.equal(f.service, "445/tcp");
  assert.equal(f.blocked, true);
  assert.equal(f.ts, 1796893921);
});

test("interim statistics logs and logtraffic-start logs are not flows (as in parser.py)", () => {
  const base = 'date=2026-12-10 time=09:00:00 type="traffic" srcip=10.0.0.1 dstip=10.0.0.2 dstport=443 proto=6';
  assert.equal(parseLine(`logid="0000000020" ${base} action="accept" sentdelta=10`), null);
  assert.equal(parseLine(`logid="0000000013" ${base} action="start"`), null);
  assert.ok(parseLine(`logid="0000000013" ${base} action="close"`));
});

test("end-to-end in JS on the synthetic demo", async () => {
  const DEMO = demoDir();
  const cfg = makeConfig();
  const nets = new NetClassifier(cfg.internal_nets);
  const toAggs = (p) => sessionize(parseText(readFileSync(p, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
  const emb = new HashingEmbedder();
  const store = new SparseVectorStore({ dim: emb.dim });
  const baseAggs = toAggs(`${DEMO}/baseline.log`), liveAggs = toAggs(`${DEMO}/live.log`);
  const profiles = await buildBaseline(baseAggs, cfg, emb, store);
  const report = analyseAll(await detect(liveAggs, { cfg, profiles, embedder: emb, store }));
  // the dense reference index gives the same detections and scores
  const flat = new FlatIndex(emb.dim);
  const profiles2 = await buildBaseline(baseAggs, cfg, emb, flat);
  const ref = await detect(liveAggs, { cfg, profiles: profiles2, embedder: emb, store: flat });
  assert.equal(ref.anomalies.length, report.anomalies.length);
  ref.results.forEach((r, i) => assert.ok(Math.abs(r.nn_score - report.results[i].nn_score) < 1e-5));
  const hosts = new Set(report.anomalies.map((a) => a.entity));
  assert.deepEqual([...hosts].sort(), ["10.10.1.15", "10.10.1.23", "10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]);
  assert.equal(report.anomalies.filter((a) => a.types.includes("CLUSTER")).length, 4);
  const t = tune(store);
  assert.ok(t.suggested_outlier_threshold > 0.5 && t.suggested_outlier_threshold < 1);

  // triage on the 10-day demo (arch/spec_ref3_d10.out.json): level, score, execution; sorted by level, then score
  const triage = (a) => [a.entity, a.analysis.attack_assessment.level, a.analysis.attack_assessment.score,
    a.analysis.execution.class, a.analysis.evidence_quality.rating];
  const bots = ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"];
  assert.deepEqual(report.anomalies.map(triage).map((x) => (bots.includes(x[0]) ? ["bot", ...x.slice(1)] : x)), [
    ["10.10.1.23", "likely", 10, "likely_scripted", "good"],
    ...bots.map(() => ["bot", "suspected", 6, "likely_scripted", "good"]),
    ["10.10.1.15", "possible", 3, "consistent_with_interactive", "good"]]);
  assert.deepEqual(report.anomalies.find((a) => a.entity === "10.10.1.15").analysis.execution.reasons, [
    "Irregular timing: 1 connection with a timing CV of 0.5 or more over 5 or more intervals.",
    "No machine-speed fan-out, systematic scanning or fixed-interval connections.",
    "Low certainty from firewall logs alone: tools can emulate these patterns."]);
  assert.ok(report.anomalies.every((a) => a.analysis.format === 2 && a.analysis.backend === "heuristic"
    && a.analysis.impact === "Not established by firewall logs." && a.analysis.ai_involvement === "Unknown; no corroborating evidence."));
  assert.ok(report.anomalies.every((a) => !("verdict" in a.analysis) && !("risk_score" in a.analysis)));

  // cluster_max_nn: only sessions without a near-exact baseline match may form a CLUSTER (bots score ~0.54)
  const nnOf = new Map(report.results.map((r) => [r.session_id, r.nn_score]));
  const botNN = report.anomalies.filter((a) => a.types.includes("CLUSTER")).map((a) => nnOf.get(a.session_id));
  assert.ok(botNN.every((s) => s < cfg.cluster_max_nn));
  const r3 = await detect(liveAggs, { cfg: { ...cfg, cluster_max_nn: Math.min(...botNN) - 0.01 }, profiles, embedder: emb, store });
  assert.equal(r3.anomalies.filter((a) => a.types.includes("CLUSTER")).length, 0, "a group the baseline already knows is not a cluster");
});

test("session cap: per-key and cross-key validation; sanitizing turns a misfit cap off with a note", () => {
  const CAP_NOTE = "Session cap turned off: it must divide 24 hours, be at least 15 minutes and at least the window.";
  let r = sanitizeConfigWithNotes({ session_cap: 1000 });
  assert.equal(r.cfg.session_cap, 0);
  assert.deepEqual(r.notes, [CAP_NOTE]);
  // a long window is kept (it is valid on its own); the cap that no longer fits it is turned off
  r = sanitizeConfigWithNotes({ window: 100000 });
  assert.equal(r.cfg.window, 100000);
  assert.equal(r.cfg.session_cap, 0);
  assert.deepEqual(r.notes, [CAP_NOTE]);
  r = sanitizeConfigWithNotes({ session_cap: "x" });
  assert.equal(r.cfg.session_cap, 86400);
  assert.deepEqual(r.notes, []);
  assert.deepEqual(sanitizeConfigWithNotes({}).notes, []);
  assert.equal(sanitizeConfig({ session_cap: 1000 }).session_cap, 0, "sanitizeConfig keeps its signature");
  assert.deepEqual(validateConfig(makeConfig({ session_cap: 21600 })), []);
  assert.equal(makeConfig().session_cap, 86400);
  for (const ok of [0, 900, 1800, 3600, 7200, 14400, 21600, 28800, 43200, 86400]) assert.deepEqual(validateConfig(makeConfig({ session_cap: ok })), [], String(ok));
  assert.deepEqual(validateConfig(makeConfig({ session_cap: 1000 })),
    ["session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 1000)"]);
  assert.equal(validateCross(makeConfig({ session_cap: 600 })).length, 1, "at least 15 minutes");
  assert.equal(validateCross(makeConfig({ session_cap: 3600, window: 7200 })).length, 1, "at least the window");
  assert.deepEqual(validateCross(makeConfig({ session_cap: 3600, window: 0 })), []);
  assert.deepEqual(validateKeys(makeConfig({ session_cap: 1000 })), [], "a whole number in range is fine on its own");
  assert.match(validateKeys(makeConfig({ session_cap: 100000 }))[0], /^session_cap must be a whole number between 0 and 86400/);
});

test("approved sources and asset roles: Settings text parsing, the stored-list rules (as Config.validate) and sanitizing", () => {
  // parsing the Settings text: one entry per line, blank lines and # comments skipped, errors by line number
  const ap = parseApprovedSources([
    "# scanners", "10.30.5.10/32, vulnerability scanner, SecOps, 2027-06-30", "", "  fd00::/8 , lab , IT ",
    "bad, x, y", "10.0.0.1, monitoring", "10.0.0.2, a, b, 2027-02-30", "10.0.0.3, a, b, 30.06.2027",
    `10.0.0.4, ${"p".repeat(101)}, b`, "10.0.0.5, a, team a, team b",
  ].join("\n"));
  assert.deepEqual(ap.entries, [
    { cidr: "10.30.5.10/32", purpose: "vulnerability scanner", owner: "SecOps", expires: "2027-06-30" },
    { cidr: "fd00::/8", purpose: "lab", owner: "IT", expires: "" },
  ]);
  assert.deepEqual(ap.errors, [
    "Approved sources, line 5: not a CIDR: bad",
    "Approved sources, line 6: purpose and owner are required",
    "Approved sources, line 7: expiry must be YYYY-MM-DD",
    "Approved sources, line 8: expiry must be YYYY-MM-DD",
    "Approved sources, line 9: purpose and owner can be at most 100 characters",
    "Approved sources, line 10: expiry must be YYYY-MM-DD", // a comma in the owner shifts the expiry
  ]);
  const ar = parseAssetRoles("10.30.0.0/16, server\r\n10.1.0.0/16\nx/33, y\n10.2.0.0/16, web, tier 1\n# 10.3.0.0/16, old\n" + `10.4.0.0/16, ${"r".repeat(61)}`);
  assert.deepEqual(ar.entries, [{ cidr: "10.30.0.0/16", role: "server" }, { cidr: "10.2.0.0/16", role: "web, tier 1" }]);
  assert.deepEqual(ar.errors, ["Asset roles, line 2: a role is required", "Asset roles, line 3: not a CIDR: x/33",
    "Asset roles, line 6: a role can be at most 60 characters"]);
  assert.deepEqual(parseApprovedSources("").entries, []);
  assert.deepEqual(parseApprovedSources(Array(501).fill("10.0.0.1, a, b").join("\n")).errors, ["Approved sources: at most 500 entries (got 501)"]);
  assert.deepEqual(parseAssetRoles(Array(2001).fill("10.0.0.0/8, r").join("\n")).errors, ["Asset roles: at most 2,000 entries (got 2,001)"]);
  assert.deepEqual(parseAssetRoles(Array(2000).fill("10.0.0.0/8, r").join("\n")).errors, []);
  assert.deepEqual(LIST_LIMITS, { approved_sources: 500, asset_roles: 2000, intel_list: 500, intel_ignore: 500 });
  // the text round-trips through the stored lists
  assert.deepEqual(parseApprovedSources(formatApprovedSources(ap.entries)), { entries: ap.entries, errors: [] });
  assert.deepEqual(parseAssetRoles(formatAssetRoles(ar.entries)), { entries: ar.entries, errors: [] });
  assert.equal(formatApprovedSources(ap.entries), "10.30.5.10/32, vulnerability scanner, SecOps, 2027-06-30\nfd00::/8, lab, IT");

  // the stored lists: validateKeys has the same rules and texts as Config.validate (tests/test_fortiprint.py)
  const ok = { cidr: "10.30.5.10/32", purpose: "vulnerability scanner", owner: "SecOps", expires: "2027-06-30" };
  assert.deepEqual(validateConfig(makeConfig({ approved_sources: [ok, { ...ok, cidr: " fd00::/8 ", expires: "" }, { ...ok, cidr: "10.1.2.3" }],
                                               asset_roles: [{ cidr: "10.30.0.0/16", role: "server" }] })), []);
  assert.deepEqual(validateKeys(makeConfig({ approved_sources: "10.0.0.0/8" })), ["approved_sources must be a list"]);
  for (const [bad, why] of [[5, "not an object"], [{ ...ok, cidr: "10.0.0.0/33" }, "not a CIDR: 10.0.0.0/33"],
    [{ ...ok, cidr: "fe80::1%eth0" }, "not a CIDR: fe80::1%eth0"], [{ ...ok, owner: " " }, "purpose and owner are required"],
    [{ cidr: "10.0.0.1", owner: "x" }, "purpose and owner are required"],
    [{ ...ok, purpose: "p".repeat(101) }, "purpose and owner can be at most 100 characters"],
    [{ ...ok, expires: "2027-02-30" }, "expiry must be YYYY-MM-DD"], [{ ...ok, expires: "30.06.2027" }, "expiry must be YYYY-MM-DD"],
    [{ ...ok, expires: null }, "expiry must be YYYY-MM-DD"],
    // only a string CIDR is quoted; lengths count characters (code points); only ASCII whitespace is ignored
    // (the same in config.py: tests/test_js_parity.py test_list_rules_identical)
    [{ ...ok, cidr: null }, "a CIDR string is required"], [{ purpose: "p", owner: "o" }, "a CIDR string is required"],
    [{ ...ok, cidr: ["10.0.0.0/8"] }, "a CIDR string is required"], [{ ...ok, cidr: "\ufeff10.0.0.0/8" }, "not a CIDR: \ufeff10.0.0.0/8"],
    [{ ...ok, purpose: "\u{1F512}".repeat(101) }, "purpose and owner can be at most 100 characters"],
    [{ ...ok, owner: " \t\n\r\f\v" }, "purpose and owner are required"]]) {
    assert.deepEqual(validateKeys(makeConfig({ approved_sources: [ok, bad] })), [`approved_sources entry 2: ${why}`], JSON.stringify(bad));
  }
  assert.deepEqual(validateKeys(makeConfig({ approved_sources: [{ ...ok, purpose: "\u{1F512}".repeat(100), cidr: "\t10.0.0.0/8\n" }],
                                             asset_roles: [{ cidr: "10.0.0.0/8", role: "\u{1F5A5}".repeat(60) }] })), []);
  assert.equal(cidrEntry("\u00a010.0.0.0/8"), null, "only ASCII whitespace around a CIDR is ignored");
  assert.deepEqual(cidrEntry(" \t10.0.0.0/8\r\n")?.plen, 8);
  // the Settings text: lengths in characters too (a line's surrounding whitespace, a BOM included, is trimmed)
  assert.deepEqual(parseApprovedSources(`\ufeff10.0.0.4, ${"\u{1F512}".repeat(100)}, b`).entries,
    [{ cidr: "10.0.0.4", purpose: "\u{1F512}".repeat(100), owner: "b", expires: "" }]);
  assert.deepEqual(parseApprovedSources(`10.0.0.4, ${"\u{1F512}".repeat(101)}, b`).errors,
    ["Approved sources, line 1: purpose and owner can be at most 100 characters"]);
  assert.deepEqual(parseAssetRoles(`10.0.0.0/8, ${"\u{1F5A5}".repeat(60)}`).errors, []);
  assert.deepEqual(parseAssetRoles(`10.0.0.0/8, ${"\u{1F5A5}".repeat(61)}`).errors, ["Asset roles, line 1: a role can be at most 60 characters"]);
  assert.deepEqual(validateKeys(makeConfig({ approved_sources: [1, ok, 2, 3] })), ["approved_sources entry 1: not an object (and 2 more invalid entries)"]);
  assert.deepEqual(validateKeys(makeConfig({ asset_roles: [{ cidr: "10.0.0.0/8", role: "" }, { cidr: "x", role: "y" }] })),
    ["asset_roles entry 1: a role is required (and 1 more invalid entry)"]);
  assert.deepEqual(validateKeys(makeConfig({ asset_roles: [{ cidr: "10.0.0.0/8", role: "r".repeat(61) }] })),
    ["asset_roles entry 1: a role can be at most 60 characters"]);
  assert.deepEqual(validateKeys(makeConfig({ approved_sources: Array(501).fill(ok) })), ["approved_sources can hold at most 500 entries (got 501)"]);
  assert.deepEqual(validateKeys(makeConfig({ asset_roles: Array(2001).fill({ cidr: "10.0.0.0/8", role: "r" }) })),
    ["asset_roles can hold at most 2000 entries (got 2001)"]);

  // sanitizing drops invalid entries one by one (with a note), never the whole list; a list too long keeps its head
  let r = sanitizeConfigWithNotes({ approved_sources: [ok, 5, { ...ok, cidr: "x" }], asset_roles: [{ cidr: "10.0.0.0/8", role: "a" }, { cidr: "10.0.0.0/8" }] });
  assert.deepEqual(r.cfg.approved_sources, [ok]);
  assert.deepEqual(r.cfg.asset_roles, [{ cidr: "10.0.0.0/8", role: "a" }]);
  assert.deepEqual(r.notes, ["approved_sources: 2 invalid entries were dropped.", "asset_roles: 1 invalid entry was dropped."]);
  r = sanitizeConfigWithNotes({ asset_roles: Array(2003).fill({ cidr: "10.0.0.0/8", role: "r" }), approved_sources: "x", min_flows: 0 });
  assert.equal(r.cfg.asset_roles.length, 2000);
  assert.deepEqual(r.cfg.approved_sources, []);
  assert.equal(r.cfg.min_flows, DEFAULT_CONFIG.min_flows);
  assert.deepEqual(r.notes, ["asset_roles: only the first 2000 entries were kept."]);
  assert.deepEqual(validateConfig(r.cfg), []);
  assert.deepEqual(sanitizeConfigWithNotes({ approved_sources: [ok] }).notes, []);
});

// ---- session-cap fixtures (IDLE 1800, W 900, MIN 5), as in tests/test_fortiprint.py
const utc = (s) => Date.parse(`${s}Z`) / 1000;
function every(src, t0, t1, step, { dsts = [["10.10.0.20", 445]], jitter = 0 } = {}) {
  const out = [];
  for (let t = utc(t0), i = 0; t <= utc(t1); t += step + (jitter ? (i * 7) % jitter : 0), i++) {
    const [dst, port] = dsts[i % dsts.length];
    const blocked = jitter > 0 && i % 9 === 4;
    out.push({ ts: t, srcip: src, dstip: dst, dstport: port, proto: 6, action: blocked ? "deny" : "close",
               sentbyte: 400 + 13 * (i % 7), rcvdbyte: blocked ? 0 : 1200 + 31 * (i % 5), service: serviceOf(port, 6), blocked });
  }
  return out;
}
const CAP_FIXTURES = {
  C1: () => every("10.0.5.11", "2026-12-09T22:00:00", "2026-12-11T02:00:00", 60),
  C2: () => [...every("10.10.1.50", "2026-12-10T08:50:00", "2026-12-10T09:40:00", 40), ...every("10.10.1.50", "2026-12-10T13:10:00", "2026-12-10T13:30:00", 40)],
  C2b: () => every("10.10.1.51", "2026-12-10T11:50:00", "2026-12-10T12:20:00", 30),
  C2c: () => every("10.10.1.52", "2026-12-10T11:40:00", "2026-12-10T12:20:00", 30),
  C3: () => every("10.10.1.60", "2026-12-09T23:40:00", "2026-12-10T00:30:00", 30),
  C3b: () => every("10.10.1.61", "2026-12-09T23:50:00", "2026-12-10T00:30:00", 30),
};
const CAP_EXPECTED = [
  ["C1", 86400, [["10.0.5.11@20261209T220000Z", 16, 104], ["10.0.5.11@20261210T000000Z", 16, 1424], ["10.0.5.11@20261211T000000Z", 16, 105]]],
  ["C1", 21600, [["10.0.5.11@20261209T220000Z", 16, 104], ...["00", "06", "12", "18"].map((h) => [`10.0.5.11@20261210T${h}0000Z`, 16, 344]),
    ["10.0.5.11@20261211T000000Z", 16, 105]]],
  ["C1", 0, [["10.0.5.11@20261209T220000Z", 16, 1665]]],
  ["C2", 86400, [["10.10.1.50@20261210T085000Z", 23, 53], ["10.10.1.50@20261210T131000Z", 23, 8]]],
  ["C2", 21600, [["10.10.1.50@20261210T085000Z", 23, 53], ["10.10.1.50@20261210T131000Z", 23, 8]]],
  ["C2b", 21600, [["10.10.1.51@20261210T115000Z", 31, 30]]],
  ["C2c", 21600, [["10.10.1.52@20261210T114000Z", 31, 9], ["10.10.1.52@20261210T120000Z", 31, 10]]],
  ["C3", 86400, [["10.10.1.60@20261209T234000Z", 31, 9], ["10.10.1.60@20261210T000000Z", 31, 30]]],
  ["C3b", 86400, [["10.10.1.61@20261209T235000Z", 31, 50]]],
];

test("session cap: the grid rule's sessions on the fixtures (as in Python)", () => {
  for (const [name, cap, expected] of CAP_EXPECTED) {
    const cfg = makeConfig({ idle_gap: 1800, window: 900, min_flows: 5, session_cap: cap });
    const got = sessionize(CAP_FIXTURES[name](), cfg).map((s) => [s.session_id, s.flows.length, s.truncated]);
    assert.deepEqual(got, expected, `${name} cap ${cap}`);
  }
});

/**
 * A flow-by-flow transcription of buildEdgesSpl (spl.js) from `| sort 0 t` on: the streamstats chain
 * (with and without the session cap), the burst appendpipe, stats, eventstats and the final evals.
 * Its rows go through the app's own row assembler, so the result can be compared with
 * sessionize + aggregate without Splunk. With cut = {hi, end}, a sliced job: only flows before hi
 * (tRange), the session's last flow as s_last (and with the session cap its activity's start as s_act),
 * and the assembler told where the job stopped.
 */
function emulateEdgesSpl(flows, cfg, cut = null) {
  const nets = new NetClassifier(cfg.internal_nets);
  const IDLE = Number(cfg.idle_gap), WIN = Number(cfg.window) || 0, C = Number(cfg.session_cap) || 0;
  const W = Number(cfg.burst_window), MIN = Number(cfg.min_flows);
  // flowLines: one row per flow with t src dst dport proto blocked sent rcvd dst_int
  const rows = flows.filter((f) => cfg.sources !== "internal" || nets.isInternal(f.srcip)).map((f) => ({
    t: f.ts, src: f.srcip, dst: f.dstip, dport: f.dstport, proto: f.proto, blocked: f.blocked ? 1 : 0,
    sent: f.sentbyte, rcvd: f.rcvdbyte, dst_int: nets.isInternal(f.dstip) ? f.dstip : null,
  })).filter((r) => !cut || r.t < cut.hi); // | where t>=lo AND t<hi
  rows.sort((a, b) => a.t - b.t); // | sort 0 t
  const prevT = new Map(), lastS0 = new Map(), minT = new Map(), edgePrev = new Map();
  for (const r of rows) {
    const prev_t = prevT.get(r.src); // streamstats current=f last(t) as prev_t by src
    prevT.set(r.src, r.t);
    const s0 = prev_t === undefined || r.t - prev_t > IDLE ? r.t : null;
    if (s0 !== null) lastS0.set(r.src, s0); // last() skips nulls
    const ek = `${r.src}\u0000${r.dst}\u0000${r.dport}\u0000${r.proto}`, e = edgePrev.get(ek);
    if (C > 0) {
      // the same few fields, reused line by line as in the SPL
      r.s_start = Math.floor(r.t / C) * C; // eval prev_t=(s0 above), s_start=floor(t/C)*C
      r.prev_t = lastS0.get(r.src); // streamstats last(prev_t) as prev_t by src
      const gk = `${r.src}\u0000${r.prev_t}\u0000${r.s_start}`; // streamstats min(t) as e_prev by src prev_t s_start
      r.e_prev = Math.min(minT.get(gk) ?? Infinity, r.t);
      minT.set(gk, r.e_prev);
      r.s_start = r.s_start - r.prev_t >= WIN ? r.e_prev : r.prev_t; // eval s_start=if(s_start-prev_t>=WIN, e_prev, prev_t)
      // streamstats current=f last(t) as e_prev last(s_start) as e_s by src dst dport proto: an edge's
      // first flow gets no e_s and keeps the e_prev above
      if (e) { r.e_prev = e.t; r.e_s = e.s; } else r.e_s = null;
      edgePrev.set(ek, { t: r.t, s: r.s_start });
      r.inw = !cfg.window || r.t - r.s_start <= WIN ? 1 : 0;
      r.iv = r.inw === 1 && r.e_s !== null && r.e_s === r.s_start ? r.t - r.e_prev : null; // e_s==s_start (null never equal)
    } else {
      r.s_start = lastS0.get(r.src);
      edgePrev.set(ek, { t: r.t, s: r.s_start });
      r.inw = !cfg.window || r.t - r.s_start <= WIN ? 1 : 0;
      r.iv = r.inw === 1 && e && e.s === r.s_start ? r.t - e.t : null;
    }
    if (r.inw !== 1) { r.dst = "~o"; r.dport = 0; r.proto = 0; }
  }
  // appendpipe: covered intervals [first, last + W] per internal peer, their maximum overlap per session
  const bPrev = new Map(), bIv = new Map(), ivs = new Map();
  for (const r of rows) {
    if (r.inw !== 1 || r.dst_int === null) continue;
    const k = `${r.src}\u0000${r.dst_int}`, p = bPrev.get(k);
    bPrev.set(k, { t: r.t, s: r.s_start });
    const n = (bIv.get(k) || 0) + (!p || p.s !== r.s_start || r.t - p.t > W ? 1 : 0);
    bIv.set(k, n);
    const ik = `${r.src}\u0000${r.s_start}\u0000${r.dst_int}\u0000${n}`, x = ivs.get(ik);
    if (x) { x.lo = Math.min(x.lo, r.t); x.hi = Math.max(x.hi, r.t); } else ivs.set(ik, { src: r.src, s_start: r.s_start, lo: r.t, hi: r.t });
  }
  const evs = new Map();
  for (const x of ivs.values()) {
    const k = `${x.src}\u0000${x.s_start}`;
    if (!evs.has(k)) evs.set(k, { src: x.src, s_start: x.s_start, list: [] });
    evs.get(k).list.push([x.lo, 0, 1], [x.hi + W, 1, -1]);
  }
  const bursts = [];
  for (const { src, s_start, list } of evs.values()) {
    list.sort((a, b) => a[0] - b[0] || a[1] - b[1]); // sort 0 src s_start b_t b_end
    let open = 0, max = 0;
    for (const [, , d] of list) { open += d; max = Math.max(max, open); }
    bursts.push({ src, s_start, dst: "~b", dport: 0, proto: 0, inw: 1, burst: max });
  }
  // stats ... by src s_start dst dport proto
  const groups = new Map();
  for (const r of [...rows, ...bursts]) {
    const k = `${r.src}\u0000${r.s_start}\u0000${r.dst}\u0000${r.dport}\u0000${r.proto}`;
    let g = groups.get(k);
    if (!g) groups.set(k, (g = { src: r.src, s_start: r.s_start, dst: r.dst, dport: r.dport, proto: r.proto, flows: 0, blocked: 0, sent: 0, rcvd: 0,
                                  first: Infinity, last: -Infinity, ivs: [], burst: null, s_act: Infinity }));
    g.flows++;
    if (r.burst !== undefined) { g.burst = Math.max(g.burst ?? -Infinity, r.burst); continue; }
    if (C > 0) g.s_act = Math.min(g.s_act, r.prev_t); // with a cut and the cap, min(prev_t) as s_act (the burst rows have none)
    g.blocked += r.blocked; g.sent += r.sent; g.rcvd += r.rcvd;
    g.first = Math.min(g.first, r.t); g.last = Math.max(g.last, r.t);
    if (r.iv !== null) g.ivs.push(r.iv);
  }
  // eventstats by src s_start: in-window flows, flows after the window, end and burst of the session
  // (and with a cut, max(last) as s_last: the burst rows have no last; with the cap too, min(s_act) as s_act)
  const sess = new Map();
  for (const g of groups.values()) {
    const k = `${g.src}\u0000${g.s_start}`;
    if (!sess.has(k)) sess.set(k, { s_flows: 0, truncated: 0, s_end: -Infinity, burst: null, s_last: -Infinity, s_act: Infinity });
    const s = sess.get(k), edge = g.dst !== "~o" && g.dst !== "~b";
    if (edge) { s.s_flows += g.flows; s.s_end = Math.max(s.s_end, g.last); }
    if (g.dst === "~o") s.truncated += g.flows;
    if (g.burst !== null) s.burst = Math.max(s.burst ?? -Infinity, g.burst);
    if (g.dst !== "~b") s.s_last = Math.max(s.s_last, g.last);
    s.s_act = Math.min(s.s_act, g.s_act);
  }
  const PROTO = { 1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmp6", 132: "sctp" };
  const out = [];
  for (const g of groups.values()) {
    const s = sess.get(`${g.src}\u0000${g.s_start}`);
    if (g.dst === "~o" || g.dst === "~b" || s.s_flows < MIN) continue;
    const pname = PROTO[g.proto] ?? String(g.proto);
    const mean = g.ivs.length ? g.ivs.reduce((a, x) => a + x, 0) / g.ivs.length : null;
    const sd = g.ivs.length ? Math.sqrt(g.ivs.reduce((a, x) => a + (x - mean) ** 2, 0) / g.ivs.length) : null;
    const ivMean = mean ?? 0;
    out.push({ src: g.src, s_start: g.s_start, s_end: s.s_end, s_flows: s.s_flows, truncated: s.truncated, burst: s.burst ?? 0,
               dst: g.dst, service: g.proto === 1 || g.proto === 58 ? pname : `${g.dport}/${pname}`, flows: g.flows, blocked: g.blocked,
               sent: g.sent, rcvd: g.rcvd, first: g.first, last: g.last, iv_mean: ivMean, iv_cv: ivMean > 0 ? sd / ivMean : null,
               ...(cut && C > 0 ? { s_act: s.s_act } : {}), ...(cut ? { s_last: s.s_last } : {}) });
  }
  return cut ? new EdgeRowAssembler(cfg).addAll(out, cut).aggs() : rowsToAggs(out, cfg);
}

test("the edge SPL's session cap chain gives the sessions and edges of sessionize + aggregate (emulated, no Splunk)", () => {
  const DEMO = demoDir();
  const live = parseText(readFileSync(`${DEMO}/live.log`, "utf8"));
  // plus an always-on server across two midnights, and activities starting 20 and 10 minutes before one
  const dsts = [["10.10.0.20", 445], ["10.10.0.10", 53], ["52.96.1.10", 443], ["10.10.0.31", 8443], ["10.10.0.21", 389]];
  const flows = [...live, ...every("10.10.0.99", "2026-12-09T20:00:00", "2026-12-11T01:00:00", 41, { dsts, jitter: 11 }),
    ...every("10.10.1.60", "2026-12-09T23:40:00", "2026-12-10T00:30:00", 30, { dsts, jitter: 7 }),
    ...every("10.10.1.61", "2026-12-09T23:50:00", "2026-12-10T00:30:00", 30, { dsts, jitter: 7 })];
  const close = (x, y) => (x === null || y === null ? x === y : Math.abs(x - y) <= 1e-9 * Math.max(1, Math.abs(x), Math.abs(y)));
  for (const over of [{}, { session_cap: 21600 }, { session_cap: 3600 }, { session_cap: 3600, window: 0 }, { session_cap: 0 }]) {
    const cfg = makeConfig(over);
    const nets = new NetClassifier(cfg.internal_nets);
    const ref = sessionize(flows.map((f) => ({ ...f })), cfg).map((s) => aggregate(s, cfg, nets));
    const spl = emulateEdgesSpl(flows, cfg);
    const label = JSON.stringify(over);
    assert.ok(ref.length > 50, label);
    assert.deepEqual(spl.map((a) => a.session_id), ref.map((a) => a.session_id), label);
    if (cfg.session_cap) assert.ok(ref.filter((a) => a.entity === "10.10.0.99").length >= 3, `${label}: the always-on server is split`);
    for (const [i, r] of ref.entries()) {
      const s = spl[i];
      assert.deepEqual([s.start, s.end, s.flows, s.truncated, s.burst], [r.start, r.end, r.flows, r.truncated, r.burst], `${label} ${r.session_id}`);
      assert.equal(s.edges.length, r.edges.length, `${label} ${r.session_id}`);
      for (const [j, re] of r.edges.entries()) {
        const se = s.edges[j];
        assert.deepEqual([se.dst, se.service, se.internal, se.flows, se.blocked, se.sent, se.rcvd, se.first, se.last],
          [re.dst, re.service, re.internal, re.flows, re.blocked, re.sent, re.rcvd, re.first, re.last], `${label} ${r.session_id} ${re.dst} ${re.service}`);
        assert.ok(close(se.iv_mean, re.iv_mean) && close(se.iv_cv, re.iv_cv), `${label} ${r.session_id} ${re.dst} ${re.service} timing`);
      }
    }
  }
});

test("a sliced job marks the sessions it may not have counted to the end; the others are complete (emulated, no Splunk)", () => {
  const live = parseText(readFileSync(`${demoDir()}/live.log`, "utf8"));
  const dsts = [["10.10.0.20", 445], ["10.10.0.10", 53], ["52.96.1.10", 443], ["10.10.0.31", 8443], ["10.10.0.21", 389]];
  // plus two sources whose flows come far apart but within idle_gap of each other (one every 1,700 s; and gaps of 18 to
  // 49 minutes around 02:00-03:00): with a one-hour cap and idle_gap + window longer than the cap, the cap starts some of
  // their sessions late in an hour, inside an older activity (10.10.1.63's session from 02:47 ends at 03:00)
  const flows = [...live, ...every("10.10.0.99", "2026-12-09T20:00:00", "2026-12-11T01:00:00", 41, { dsts, jitter: 11 }),
    ...every("10.10.1.60", "2026-12-09T23:40:00", "2026-12-10T00:30:00", 30), ...every("10.10.1.61", "2026-12-09T23:50:00", "2026-12-10T00:30:00", 30),
    ...every("10.10.1.62", "2026-12-09T22:00:00", "2026-12-10T18:00:00", 1700),
    ...["01:00", "01:40", "01:58", "02:47", "02:55", "03:10", "03:40", "04:20"].flatMap((t) => every("10.10.1.63", `2026-12-10T${t}:00`, `2026-12-10T${t}:00`, 1))];
  flows.sort((a, b) => a.ts - b.ts);
  // job ends (tRange hi): 15 minutes after midnight (a slice nudged to end on the grid point), and through the day
  const cuts = ["2026-12-10T00:15:00", "2026-12-10T03:30:00", "2026-12-10T07:20:00", "2026-12-10T08:50:00", "2026-12-10T09:35:00",
    "2026-12-10T11:05:00", "2026-12-10T13:20:00", "2026-12-10T14:45:00", "2026-12-10T16:00:00", "2026-12-11T00:15:00"].map(utc);
  const CLOSED_LATE = [{ session_cap: 3600, idle_gap: 1800, window: 2700, min_flows: 1 }, { session_cap: 3600, idle_gap: 3000, window: 900, min_flows: 1 }];
  for (const over of [{}, { session_cap: 21600 }, { session_cap: 0 }, ...CLOSED_LATE]) {
    const cfg = makeConfig(over), label = JSON.stringify(over), C = cfg.session_cap, idle = cfg.idle_gap, win = cfg.window;
    const full = new Map(emulateEdgesSpl(flows, cfg).map((a) => [a.session_id, a]));
    // worked out here from the flows, flow by flow: the start of each flow's activity, and where the cap ends a session (its
    // first grid point after its start that is at least the window after its activity's start)
    const actOf = new Map(), lastT = new Map(), flowsOf = new Map();
    for (const f of flows) {
      const p = lastT.get(f.srcip);
      actOf.set(`${f.srcip}@${f.ts}`, p === undefined || f.ts - p > idle ? f.ts : actOf.get(`${f.srcip}@${p}`));
      lastT.set(f.srcip, f.ts);
      if (!flowsOf.has(f.srcip)) flowsOf.set(f.srcip, []);
      flowsOf.get(f.srcip).push(f.ts);
    }
    const capEnd = (a) => {
      const act = actOf.get(`${a.entity}@${a.start}`);
      let e = Math.floor(a.start / C) * C + C;
      while (e - act < win) e += C;
      return { act, e };
    };
    let open = 0, short = 0, closedLate = 0;
    for (const hi of cuts) {
      // a slice's sessions start at least the window before its job's end
      const job = emulateEdgesSpl(flows, cfg, { hi, end: hi + 3600 }).filter((a) => a.start < hi - cfg.window);
      for (const a of job) {
        const r = full.get(a.session_id), at = `${label} ${a.session_id} cut ${hi}`;
        assert.ok(r, at);
        assert.equal(a.flows, r.flows, at);
        if (a.truncated < r.truncated) short++;
        if (a.truncated_open) { open++; assert.ok(a.truncated <= r.truncated, at); } else {
          assert.equal(a.truncated, r.truncated, `${at}: a count not marked open is complete`);
          assert.ok(!("truncated_open" in a), at);
        }
        if (!C) continue;
        // and a session the cap ended by the job's end is never marked open, however late in its hour it started
        const { act, e } = capEnd(a);
        if (e <= hi) assert.ok(!a.truncated_open, `${at}: the cap ended it at ${e}, before the job's end`);
        // the case of a session the cap started late in an hour inside an older activity, its last flow less than
        // idle_gap before the job's end: it ends one cap after its grid point, not one cap later
        const last = Math.max(...flowsOf.get(a.entity).filter((t) => t >= a.start && t < e));
        if (act < a.start && a.start + win > e && e <= hi && hi - last <= idle) closedLate++;
      }
      // a job that ends with the range counts as far as one search over the range does: never open
      assert.ok(emulateEdgesSpl(flows, cfg, { hi, end: hi }).every((a) => !("truncated_open" in a)), label);
    }
    assert.ok(open > 0 && short > 0 && open >= short, `${label}: ${open} open, ${short} cut short`);
    if (CLOSED_LATE.includes(over)) assert.ok(closedLate > 0, `${label}: ${closedLate} sessions the cap started late in an hour and ended before a job's end`);
  }
  // at 00:15, 15 minutes after a grid point: 10.10.1.60 (from 23:40) and the always-on server (from 20:00) were split at
  // midnight by the 24-hour cap, so their counts are complete although their last flows came just before it;
  // 10.10.1.61 (from 23:50, under the window before midnight) goes on to 00:30
  const at15 = (cfg) => new Map(emulateEdgesSpl(flows, cfg, { hi: cuts[0], end: cuts[0] + 3600 }).map((a) => [a.session_id, a]));
  const capped = at15(makeConfig()), uncapped = at15(makeConfig({ session_cap: 0 }));
  assert.deepEqual(["10.10.1.60@20261209T234000Z", "10.10.0.99@20261209T200000Z", "10.10.1.61@20261209T235000Z"]
    .map((id) => [capped.get(id).truncated, capped.get(id).truncated_open ?? false]), [[9, false], [294, false], [19, true]]);
  assert.equal(uncapped.get("10.10.1.60@20261209T234000Z").truncated_open, true, "without the cap the activity goes on past 00:15");
});

test("a sliced job does not mark open a session the cap started late in an hour and ended before the job's end (emulated, no Splunk)", () => {
  // cap 3600, window 2700, idle_gap 1800 (idle_gap + window longer than the cap); one source, flows 300-1,500 s apart. The
  // activity starts at G-3000; the cap starts a session at G+1100 (the activity began more than the window before G) and
  // the next grid point, G+3600, ends it: the next session starts at G+3700. A job reads flows before hi = G+4500, a slice
  // end well before the load's end.
  const cfg = makeConfig({ session_cap: 3600, window: 2700, idle_gap: 1800, min_flows: 1 });
  const G = 1796947200; // 2026-12-11 00:00 UTC, a multiple of 3600
  const flows = [-3000, -1500, -300, 1100, 2500, 3500, 3700, 4400, 5000].map((d) => ({ ts: G + d, srcip: "10.10.1.11", dstip: "10.20.0.1",
    dstport: 445, proto: 6, service: "445/tcp", blocked: false, sentbyte: 100, rcvdbyte: 200 }));
  const hi = G + 4500, cut = { hi, end: G + 86400 }, id = "10.10.1.11@20261211T001820Z";
  const truth = sessionize(flows.map((f) => ({ ...f })), cfg).map((x) => aggregate(x, cfg));
  assert.deepEqual(truth.map((a) => a.start - G), [-3000, 1100, 3700]);
  const t = truth[1], g = emulateEdgesSpl(flows.filter((f) => f.ts < hi), cfg, cut).find((a) => a.session_id === id);
  assert.deepEqual([g.flows, g.end - G, g.truncated], [3, 3500, 0]);
  assert.deepEqual([t.flows, t.end - G, t.truncated], [g.flows, g.end - G, g.truncated]);
  assert.ok(!("truncated_open" in g), "the cap ended the session at G+3600, before the job's end");
  const quality = (agg) => {
    const fp = fingerprintAgg(agg, new ProfileStore(), cfg);
    const an = { session_id: agg.session_id, entity: agg.entity, start: agg.start, types: ["OUTLIER"], signals: fp.signals, features: fp.features };
    annotateAnomaly(an, cfg, []);
    return heuristicAnalysis(an, cfg).evidence_quality;
  };
  assert.deepEqual(quality(g), quality(t));
  assert.ok(!quality(g).reasons.some((r) => /search slice/.test(r)));
  // the job's rows give the start of the session's activity (s_act); a job that did not return it leaves the session
  // marked open, as before: the session's own start then stands in for it, and from G+1100 the cap would end it at G+7200
  const rows = [];
  for (const e of g.edges) rows.push({ src: g.entity, s_start: g.start, s_end: g.end, s_flows: g.flows, truncated: g.truncated, burst: g.burst, ...e,
    s_last: G + 3500 });
  assert.equal(new EdgeRowAssembler(cfg).addAll(rows.map((r) => ({ ...r, s_act: G - 3000 })), cut).aggs()[0].truncated_open, undefined);
  assert.equal(new EdgeRowAssembler(cfg).addAll(rows, cut).aggs()[0].truncated_open, true);
  // a job that ends before that grid point (hi = G+3550) may not have seen the session to its end: open with s_act too
  assert.equal(new EdgeRowAssembler(cfg).addAll(rows.map((r) => ({ ...r, s_act: G - 3000 })), { hi: G + 3550, end: G + 86400 }).aggs()[0].truncated_open, true);
});

test("fingerprint v2 config keys: defaults, per-key rules and sanitizing", () => {
  const keys = ["retry_min_flows", "auth_repeat_flows", "broad_hosts", "broad_services", "min_timing_intervals"];
  assert.deepEqual(keys.map((k) => DEFAULT_CONFIG[k]), [6, 20, 10, 5, 5]);
  assert.deepEqual(Object.keys(AUTH_SERVICES).sort(), ["22/tcp", "3389/tcp", "389/tcp", "445/tcp", "5985/tcp", "5986/tcp", "636/tcp", "88/tcp", "88/udp"]);
  for (const k of keys) {
    assert.deepEqual(validateKeys(makeConfig({ [k]: 1 })), [`${k} must be a whole number between 2 and ∞ (got 1)`], k);
    assert.deepEqual(validateKeys(makeConfig({ [k]: 2.5 })), [`${k} must be a whole number between 2 and ∞ (got 2.5)`], k);
    assert.deepEqual(validateConfig(makeConfig({ [k]: 2 })), [], k);
    assert.equal(sanitizeConfig({ [k]: 0 })[k], DEFAULT_CONFIG[k], `${k}: an invalid stored value falls back to the default`);
  }
});

test("ipv4Int reads addresses as Python ipaddress does", () => {
  const cases = ["10.20.0.1", "0.0.0.0", "255.255.255.255", "10.020.0.1", "256.1.1.1", "10.0.0", "fe80::1", "::ffff:10.1.2.3", " 10.0.0.1", "x"];
  const py = JSON.parse(execFileSync("python3", ["-c", `
import ipaddress, json
def f(s):
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    return int(a) if a.version == 4 else None
print(json.dumps([f(c) for c in ${JSON.stringify(cases)}]))`]).toString());
  assert.deepEqual(cases.map(ipv4Int), py);
  assert.equal(ipv4Int(null), null);
});

test("profile subnet index: built by update, rebuilt from JSON, never saved", async () => {
  const DEMO = demoDir();
  const cfg = makeConfig();
  const nets = new NetClassifier(cfg.internal_nets);
  const aggs = sessionize(parseText(readFileSync(`${DEMO}/baseline.log`, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
  const emb = new HashingEmbedder();
  const profiles = await buildBaseline(aggs, cfg, emb, new SparseVectorStore({ dim: emb.dim }));
  const counted = new Map();
  for (const d of profiles.peerSources.keys()) counted.set(subnetOf(d), (counted.get(subnetOf(d)) || 0) + 1);
  assert.deepEqual([...profiles.subnetKnown].sort(), [...counted].sort());
  const json = profiles.toJSON();
  assert.deepEqual(Object.keys(json), ["hosts", "peer_sources"]);
  assert.deepEqual([...ProfileStore.fromJSON(json).subnetKnown].sort(), [...counted].sort());
  assert.equal(profiles.subnetKnownCount("10.10.0.0/24"), 13);
  assert.equal(profiles.subnetKnownCount("10.99.0.0/24"), 0);
  assert.ok(profiles.hasPeer("10.10.0.10") && !profiles.hasPeer("10.10.0.77"));
  // a blocked edge adds nothing; a destination counts once however many sources reach it
  const fresh = new ProfileStore();
  const edge = (dst, blocked) => ({ dst, service: "445/tcp", internal: true, flows: 2, blocked, sent: 1, rcvd: 1, first: 0, last: 1, iv_mean: 1, iv_cv: 0 });
  fresh.update({ entity: "10.10.1.1", start: 0, end: 1, edges: [edge("10.10.5.1", 2), edge("10.10.5.2", 1)] });
  fresh.update({ entity: "10.10.1.2", start: 0, end: 1, edges: [edge("10.10.5.2", 0), edge("10.10.6.1", 0)] });
  assert.deepEqual([...fresh.subnetKnown].sort(), [["10.10.5.0/24", 1], ["10.10.6.0/24", 1]]);
});

test("fingerprint v2 on the demo: anomalies carry start/end, signal details and the connections in time order", async () => {
  const DEMO = demoDir();
  const cfg = makeConfig();
  const nets = new NetClassifier(cfg.internal_nets);
  const toAggs = (p) => sessionize(parseText(readFileSync(p, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
  const emb = new HashingEmbedder();
  const store = new SparseVectorStore({ dim: emb.dim });
  const profiles = await buildBaseline(toAggs(`${DEMO}/baseline.log`), cfg, emb, store);
  const liveAggs = toAggs(`${DEMO}/live.log`);
  const report = await detect(liveAggs, { cfg, profiles, embedder: emb, store });
  const byHost = new Map(report.anomalies.map((a) => [a.entity, a]));
  assert.deepEqual([...byHost.keys()].sort(), ["10.10.1.15", "10.10.1.23", "10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]);
  const a23 = byHost.get("10.10.1.23");
  const agg = liveAggs.find((x) => x.session_id === a23.session_id);
  assert.deepEqual([a23.start, a23.end], [agg.start, agg.end]);
  assert.deepEqual(a23.edges_in_time_order, edgeSequence(agg, 40, cfg.min_timing_intervals));
  assert.deepEqual(a23.edges, edgeTable(agg, 40, cfg.min_timing_intervals));
  const fp = fingerprintAgg(agg, profiles, cfg);
  assert.deepEqual(a23.signals.map((s) => s.details), fp.signals.map((s) => s.details));
  const kinds = a23.signals.map((s) => s.kind);
  assert.ok(!kinds.includes("high_deny_ratio"), "the blocked flows are the swept ones: no stacking");
  assert.equal(a23.signals.find((s) => s.kind === "lateral_admin_fanout").text, "Permitted admin-port fan-out (RDP ports) to 6 internal hosts");
  assert.equal(byHost.get("10.10.1.40").signals.find((s) => s.kind === "periodic_beacon").text,
    "Metronomic periodic connections: 45.77.12.9 8443/tcp every 60s (cv 0.01 over 12 intervals)");
  // the connection rows: permitted flows, last contact and the timing once there are enough intervals
  for (const row of a23.edges_in_time_order) {
    assert.equal(row.allowed, row.flows - row.blocked);
    assert.equal(row.n_iv, row.flows - 1);
    if (row.n_iv < cfg.min_timing_intervals) assert.ok(row.every_s === null && row.cv === null);
  }
  assert.ok(a23.edges_in_time_order.every((r, i, xs) => i === 0 || xs[i - 1].offset_s <= r.offset_s));
});

// ------------------------------------------------------------------ triage (spec §5)
const APPROVED = { cidr: "10.10.1.30/32", purpose: "vulnerability scanner", owner: "SecOps", expires: "2027-06-30" };
const ROLE = { cidr: "10.10.1.0/24", role: "workstation" };
const MINOR = { severity: "minor", text: "Flows came from accelerated summaries (tstats): ip-conn counts as allowed, UTM blocks "
  + "count as blocked, and timing is in whole seconds, so blocked shares and timing are less exact." };
const T0 = 1796983200; // 2026-12-11 10:00:00 UTC

/** The F1 probe of tests/signal_fixtures.py: 250 sequential destinations every 0.5 s on 445/tcp, 80 % blocked. */
function f1Flows() {
  return Array.from({ length: 250 }, (_, i) => {
    const blocked = i % 5 !== 0;
    return { ts: T0 + i * 0.5, srcip: "10.10.1.30", dstip: `10.20.${Math.floor(i / 250)}.${(i % 250) + 1}`, dstport: 445, proto: 6,
             action: blocked ? "deny" : "accept", sentbyte: 60, rcvdbyte: blocked ? 0 : 300, duration: 0, user: "",
             service: serviceOf(445, 6), blocked };
  });
}

test("triage: the LLM prompt for the F1 probe (approved source, asset role, one minor run warning) matches its snapshot", async () => {
  const DEMO = demoDir();
  const cfg = makeConfig({ approved_sources: [APPROVED], asset_roles: [ROLE] });
  const nets = new NetClassifier(cfg.internal_nets);
  const emb = new HashingEmbedder();
  const profiles = await buildBaseline(sessionize(parseText(readFileSync(`${DEMO}/baseline.log`, "utf8")), cfg)
    .map((s) => aggregate(s, cfg, nets)), cfg, emb, new SparseVectorStore({ dim: emb.dim }));
  const [session] = sessionize(f1Flows(), cfg);
  const agg = aggregate(session, cfg, nets);
  const fp = fingerprintAgg(agg, profiles, cfg);
  const a = {
    session_id: agg.session_id, entity: agg.entity, start: agg.start, end: agg.end, types: ["OUTLIER"], nn_score: 0.62,
    own_history_score: null, cluster: null,
    signals: fp.signals.map(({ pillar, kind, severity, text, details }) => ({ pillar, kind, severity, text, details })),
    fingerprint: fp.text, features: fp.features, edges_in_time_order: edgeSequence(agg, 40, cfg.min_timing_intervals),
  };
  annotateAnomaly(a, cfg, [MINOR]);
  const prompt = buildPrompt(a);
  const snap = new URL("./fixtures/prompt_F1.js.txt", import.meta.url);
  if (process.env.FORTIPRINT_UPDATE_SNAPSHOTS) writeFileSync(snap, prompt);
  assert.equal(prompt, readFileSync(snap, "utf8"));
  // threat intel attached with no match (spec 4.5): the prompt is the snapshot, byte for byte; so is the triage
  const before = heuristicAnalysis(structuredClone(a), cfg);
  for (const intel of [{ matches: [], more: 0 }, { matches: [], more: 3 }]) {
    const b = { ...structuredClone(a), intel };
    assert.equal(buildPrompt(b), prompt, JSON.stringify(intel));
    assert.deepEqual(heuristicAnalysis(b, cfg), before);
  }
  // the parts: the system prompt and context first, the evidence, the notes, the return line
  assert.ok(prompt.startsWith(`${SYSTEM_PROMPT}\n\n${CONTEXT.OUTLIER}\n\nSESSION EVIDENCE (JSON):\n{`));
  const evidence = JSON.parse(prompt.split("SESSION EVIDENCE (JSON):\n")[1].split("\n\nAPPROVED SOURCE")[0]);
  assert.deepEqual(Object.keys(evidence), ["session_id", "entity", "start", "types", "nn_score", "own_history_score", "cluster",
    "signals", "fingerprint", "features", "edges_in_time_order", "annotations"]);
  assert.deepEqual(evidence.annotations.approved_source, { ...APPROVED, expired: false });
  assert.ok(prompt.endsWith("\n\nAPPROVED SOURCE: 10.10.1.30 is listed as an approved source (vulnerability scanner, owner SecOps, "
    + "expires 2027-06-30). Still assess it; an approved source can still be compromised.\nASSET ROLE: workstation (10.10.1.0/24).\n"
    + `RUN WARNINGS (data quality):\n- [minor] ${MINOR.text}\n\nReturn JSON with: summary, attack_assessment {level, label, score, `
    + "patterns [{key, name, qualifier, evidence, validate}]}, execution {class, label, reasons, adaptive_note}, evidence_quality "
    + "{rating, reasons, not_checked}, impact, ai_involvement, context, attack_techniques, recommended_actions."));
  // the triage of the same probe (spec §5.11 F1 with the approved-source and role annotations)
  const an = heuristicAnalysis(a, cfg);
  assert.deepEqual([an.attack_assessment.label, an.attack_assessment.level, an.attack_assessment.score, an.execution.class],
    ["suspected horizontal scanning", "suspected", 5, "likely_scripted"]);
  assert.deepEqual(an.context.slice(1), ["Blocked share: 200 of 250 flows (80%).",
    "Approved source (vulnerability scanner, owner SecOps, expires 2027-06-30): still scored; an approved source can still be compromised.",
    "Asset role of 10.10.1.30: workstation (10.10.1.0/24)."]);
  assert.equal(an.evidence_quality.rating, "limited");
  assert.deepEqual(an.evidence_quality.reasons, [MINOR.text]);
  assert.equal(an.recommended_actions.at(-1), "Confirm with SecOps that this activity matches the approved purpose "
    + "(vulnerability scanner); an approved source can still be compromised.");
});

test("triage: CIDR entries and annotation matching", () => {
  assert.equal(cidrEntry("10.0.0.0/33"), null);
  assert.equal(cidrEntry("fe80::/64%eth0"), null);
  assert.equal(cidrEntry("10.0.0.0/+8"), null);
  assert.equal(cidrEntry("10.0.0.0/ 8"), null);
  assert.equal(cidrEntry("not an address"), null);
  assert.equal(cidrEntry(42), null);
  // "::" must stand for at least one group (as Python's ipaddress); too many groups never throws
  assert.equal(cidrEntry("1:2:3:4:5:6:7::8/128"), null);
  assert.equal(cidrEntry("1:2:3:4:5:6::1.2.3.4"), null);
  assert.equal(cidrEntry("fd00:1:2:3:4:5:6:7:8::/64"), null);
  assert.equal(cidrEntry("1:2:3:4:5:6:7:8:9::1/64"), null);
  assert.equal(parseIP("::1:2:3:4:5:6:7:8"), null);
  assert.equal(cidrEntry("1:2:3:4:5:6:7::").plen, 128);
  assert.equal(cidrEntry("::2:3:4:5:6:7:8/128").contains("0:2:3:4:5:6:7:8"), true);
  assert.equal(cidrEntry("::ffff:1.2.3.4").contains("::ffff:102:304"), true);
  const e = cidrEntry(" 10.1.0.0/16 ");
  assert.deepEqual([e.v, e.plen, e.contains("10.1.200.3"), e.contains("10.2.0.1"), e.contains("fd00::1")], [4, 16, true, false, false]);
  assert.equal(cidrEntry("10.1.2.3").plen, 32);
  const v6 = cidrEntry("fd00:10::/64");
  assert.deepEqual([v6.v, v6.contains("fd00:10::5"), v6.contains("fd00:11::5"), v6.contains("10.1.2.3")], [6, true, false, false]);

  const cfg = makeConfig({
    approved_sources: [{ cidr: "10.10.0.0/16", purpose: "wide", owner: "A", expires: "" }, "10.10.1.30/32", { cidr: "bad" },
      { cidr: "10.10.1.0/24", purpose: "first", owner: "B", expires: "2026-12-10" },
      { cidr: "10.10.1.0/24", purpose: "second", owner: "C", expires: "" }],
    asset_roles: [{ cidr: "10.10.1.30", role: 7 }],
  });
  const a = { entity: "10.10.1.30", start: T0 };
  assert.deepEqual(annotateAnomaly(a, cfg, [MINOR]), {
    approved_source: { cidr: "10.10.1.0/24", purpose: "first", owner: "B", expires: "2026-12-10", expired: true },
    approved_list_in_use: true, asset_role: { cidr: "10.10.1.30", role: "" }, run_warnings: [MINOR] });
  assert.equal(a.annotations.approved_source.purpose, "first");
  // an expiry on the session's own UTC day has not passed; a start that is not a time never expires an entry
  assert.equal(annotateAnomaly({ entity: "10.10.1.30", start: T0 - 86400 }, cfg).approved_source.expired, false);
  assert.equal(annotateAnomaly({ entity: "10.10.1.30", start: Infinity }, cfg).approved_source.expired, false);
  assert.deepEqual(annotateAnomaly({ entity: "not-an-ip", start: T0 }, cfg),
    { approved_source: null, approved_list_in_use: true, asset_role: null, run_warnings: [] });
  assert.equal(annotateAnomaly({ entity: "10.10.1.30", start: T0 }, makeConfig()).approved_list_in_use, false);
  // the address is read as Python's ipaddress.ip_address reads it: with spaces around it, no entry matches
  for (const pad of [" 10.10.1.30", "10.10.1.30 ", "10.10.1.30\t", "\u00a010.10.1.30", "10.10.1.30\n"]) {
    assert.deepEqual(annotateAnomaly({ entity: pad, start: T0 }, cfg), { approved_source: null, approved_list_in_use: true, asset_role: null,
                                                                        run_warnings: [] }, JSON.stringify(pad));
  }
  assert.equal(cidrEntry("fd00:10::/64").contains(" fd00:10::5"), false);
  assert.equal(cidrEntry("10.0.0.0/8").contains(null), false);
});

test("fingerprint: only real admin and authentication ports count, not the names of Object.prototype (as in Python)", () => {
  // a crafted sessions JSON or edge-row CSV can carry any service text
  const cfg = makeConfig();
  const edge = (i, service) => ({ dst: `10.0.0.${i}`, service, internal: true, flows: 25, blocked: 0, sent: 100, rcvd: 100,
                                   first: T0 + i, last: T0 + i + 240, iv_mean: 10, iv_cv: 0 });
  const services = ["constructor", "toString", "__proto__", "valueOf", "hasOwnProperty", "isPrototypeOf"];
  const agg = { session_id: "10.10.1.1@x", entity: "10.10.1.1", start: T0 + 1, end: T0 + 246, flows: 25 * services.length, truncated: 0,
                burst: 0, edges: services.map((s, i) => edge(i + 1, s)) };
  const fp = fingerprintAgg(agg, new ProfileStore(), cfg);
  assert.equal(fp.features.max_auth_allowed_flows, 0);
  assert.deepEqual(fp.signals.map((s) => s.kind).filter((k) => ["lateral_admin_fanout", "blocked_admin_fanout", "auth_service_repeat"].includes(k)), []);
  assert.ok(!fp.text.includes("[native code]") && !fp.text.includes("[object Object]"));
  // the same session on real admin ports does fan out
  const real = fingerprintAgg({ ...agg, edges: ["22/tcp", "445/tcp", "3389/tcp", "5985/tcp", "135/tcp", "22/tcp"].map((s, i) => edge(i + 1, s)) },
                              new ProfileStore(), cfg);
  assert.ok(real.signals.some((s) => s.kind === "lateral_admin_fanout"));
  assert.equal(real.features.max_auth_allowed_flows, 25);
});

test("R11: a sweep with one permitted RDP flow per host stays scanning; the Connections table puts timed and permitted edges first", () => {
  const cfg = makeConfig();
  const edge = (dst, service, flows, blocked, sent, first) => ({ dst, service, internal: dst.startsWith("10."), flows, blocked, sent, rcvd: 0,
    first, last: first + 30 * (flows - 1), iv_mean: flows > 1 ? 30 : 0, iv_cv: flows > 1 ? 0 : null });
  // 20 hosts on 3389/tcp, one permitted flow each; the last 10 also one blocked retry
  const sweep = Array.from({ length: 20 }, (_, i) => edge(`10.20.0.${i + 1}`, "3389/tcp", i < 10 ? 1 : 2, i < 10 ? 0 : 1, 100, T0 + i / 2));
  const agg = { session_id: "10.10.1.30@x", entity: "10.10.1.30", start: T0, end: T0 + 40, flows: 30, truncated: 0, burst: 20, edges: sweep };
  const kinds = fingerprintAgg(agg, new ProfileStore(), cfg).signals.map((s) => s.kind);
  assert.ok(kinds.includes("horizontal_sweep") && !kinds.includes("lateral_admin_fanout") && !kinds.includes("blocked_admin_fanout"), kinds.join());
  // a second permitted flow to 5 of the hosts is admin-port use
  const twice = { ...agg, edges: sweep.map((e, i) => (i < 5 ? { ...e, flows: 2 } : e)) };
  assert.equal(fingerprintAgg(twice, new ProfileStore(), cfg).signals.find((s) => s.kind === "lateral_admin_fanout")?.text,
               "Permitted admin-port fan-out (RDP ports) to 5 internal hosts");
  const more = [edge("10.20.1.1", "445/tcp", 3, 3, 60, T0 + 1), edge("203.0.113.9", "443/tcp", 1, 0, 760e6, T0 + 2), edge("10.10.0.10", "53/udp", 6, 0, 80, T0 + 3)];
  assert.deepEqual(edgeTable({ ...agg, edges: [...more, ...sweep] }, 4, 5).map((r) => r.dst ?? r.note),
                   ["10.10.0.10", "203.0.113.9", "10.20.0.1", "10.20.0.10", "19 more edges omitted"]);
  // equal bytes: by destination, then service (service first would put 10.10.0.21 139/tcp second)
  const tied = [edge("10.10.0.21", "139/tcp", 1, 0, 1400, T0 + 4), edge("10.10.0.20", "445/tcp", 1, 0, 1400, T0 + 5),
                edge("10.10.0.20", "139/tcp", 1, 0, 1400, T0 + 6)];
  assert.deepEqual(edgeTable({ ...agg, edges: [...tied, ...sweep] }, 3, 5).map((r) => r.note ?? `${r.dst} ${r.service}`),
                   ["10.10.0.20 139/tcp", "10.10.0.20 445/tcp", "10.10.0.21 139/tcp", "20 more edges omitted"]);
});

test("triage: sorting by level, then score; annotations never change the assessment", () => {
  const anomaly = (entity, kinds, flows = 50) => ({ session_id: `${entity}@x`, entity, start: T0, types: ["OUTLIER"], nn_score: 0.5,
    cluster: null, features: { flows, distinct_peers: 1, distinct_services: 1 },
    signals: kinds.map((k) => ({ pillar: "structure", kind: k, severity: 3, text: `${k}: x`, details: [] })) });
  const kinds = { "10.0.0.1": [], "10.0.0.2": ["lateral_admin_fanout"], "10.0.0.3": ["new_host"], "10.0.0.4": ["horizontal_sweep"],
    "10.0.0.5": ["blocked_admin_fanout"], "10.0.0.6": ["vertical_scan", "large_upload"] };
  const report = analyseAll({ anomalies: Object.entries(kinds).map(([h, k]) => anomaly(h, k)) }, { runWarnings: [MINOR] });
  assert.deepEqual(report.anomalies.map((a) => [a.entity, a.analysis.attack_assessment.level, a.analysis.attack_assessment.score]), [
    ["10.0.0.6", "likely", 10], ["10.0.0.4", "suspected", 5], ["10.0.0.2", "possible", 3], ["10.0.0.5", "possible", 2],
    ["10.0.0.3", "unknown", 0], ["10.0.0.1", "no_indication", 0]]);
  assert.deepEqual(report.run_warnings, [MINOR]);
  assert.ok(report.anomalies.every((a) => a.analysis.evidence_quality.rating === "limited"));
  assert.deepEqual(Object.keys(LEVEL_RANK), ["likely", "suspected", "possible", "unknown", "no_indication"]);
  const plain = heuristicAnalysis(anomaly("10.10.1.30", ["horizontal_sweep"]));
  const a = anomaly("10.10.1.30", ["horizontal_sweep"]);
  annotateAnomaly(a, makeConfig({ approved_sources: [APPROVED], asset_roles: [ROLE] }));
  const listed = heuristicAnalysis(a);
  assert.deepEqual(listed.attack_assessment, plain.attack_assessment);
  assert.deepEqual(listed.execution, plain.execution);
});

// ---- cap-boundary sessions: their own OUTLIER threshold (DESIGN.md, section 4 "Detection", "Cap-boundary sessions") ----

test("cap-boundary sessions: start less than the idle gap after a multiple of the cap (as engine.cap_boundary)", () => {
  const G = Date.UTC(2026, 11, 10) / 1000; // 00:00 UTC, a multiple of every cap
  const cases = [
    [G, 86400, 1800, true], [G + 30, 86400, 1800, true], [G + 1799.999, 86400, 1800, true], [G + 1800, 86400, 1800, false],
    [G - 0.001, 86400, 1800, false], [G + 900, 86400, 600, false], [G + 599, 86400, 600, true],
    [G + 6 * 3600 + 5, 21600, 1800, true], [G + 6 * 3600 + 5, 86400, 1800, false], [G + 6 * 3600 - 1, 21600, 1800, false],
    [G, 0, 1800, false], [G + 30, 0, 1800, false], // no cap: no cap-boundary sessions
  ];
  for (const [t, cap, idle, want] of cases) assert.equal(capBoundary(t, cap, idle), want, `${t - G} s, cap ${cap}, idle ${idle}`);
  // the cap's own continuations: the fixtures' always-on source IP (C1) at each grid point it splits
  const flows = [];
  for (let t = G - 2 * 3600; t <= G + 86400 + 2 * 3600; t += 60) flows.push({ ts: t, srcip: "10.0.5.11", dstip: "10.10.0.20", dstport: 445, proto: 6, action: "close", sentbyte: 1, rcvdbyte: 1 });
  for (const cap of [86400, 21600]) {
    const cfg = makeConfig({ session_cap: cap });
    const starts = sessionize(flows, cfg).map((x) => x.start);
    assert.deepEqual(starts.map((t) => capBoundary(t, cap, cfg.idle_gap)), starts.map((t, i) => i > 0), String(cap));
  }
});

test("cap_outlier_threshold: empty by default, a threshold like outlier_threshold when set; older settings read it as empty", () => {
  assert.equal(DEFAULT_CONFIG.cap_outlier_threshold, null);
  assert.equal(makeConfig({ outlier_threshold: 0.91 }).cap_outlier_threshold, null, "settings saved before the key existed");
  for (const ok of [null, -1, 0, 0.8561, 1]) assert.deepEqual(validateConfig(makeConfig({ cap_outlier_threshold: ok })), [], String(ok));
  for (const [bad, got] of [[1.5, "1.5"], [-1.01, "-1.01"], [NaN, "NaN"], [Infinity, "Infinity"], ["0.9", "0.9"], [true, "true"], [undefined, "undefined"]]) {
    assert.deepEqual(validateKeys(makeConfig({ cap_outlier_threshold: bad })), [`cap_outlier_threshold must be empty or a number between -1 and 1 (got ${got})`], String(bad));
  }
  assert.equal(sanitizeConfig({ cap_outlier_threshold: 2 }).cap_outlier_threshold, null, "an invalid stored value falls back to empty");
  assert.equal(sanitizeConfig({ cap_outlier_threshold: 0.85 }).cap_outlier_threshold, 0.85);
  // applying an auto-tune result sets both; no cap-boundary suggestion (or an older result) clears it
  assert.deepEqual(appliedThresholds({ suggested_outlier_threshold: 0.9, suggested_cap_outlier_threshold: 0.85 }), { outlier_threshold: 0.9, cap_outlier_threshold: 0.85 });
  assert.deepEqual(appliedThresholds({ suggested_outlier_threshold: 0.9, suggested_cap_outlier_threshold: null }), { outlier_threshold: 0.9, cap_outlier_threshold: null });
  assert.deepEqual(appliedThresholds({ suggested_outlier_threshold: 0.9 }), { outlier_threshold: 0.9, cap_outlier_threshold: null });
});

// a baseline of capAggs's first three days, and its fourth day as live sessions
async function capSetup(opts = {}) {
  const all = capAggs({ days: 4, ...opts }), split = Date.UTC(2026, 11, 4) / 1000;
  const emb = new HashingEmbedder(), store = new SparseVectorStore({ dim: emb.dim });
  const profiles = await buildBaseline(all.filter((a) => a.start < split), makeConfig(), emb, store);
  return { emb, store, profiles, live: all.filter((a) => a.start >= split) };
}

test("detect: a cap-boundary session is OUTLIER below cap_outlier_threshold when set, else below outlier_threshold; nothing is left out", async () => {
  const { emb, store, profiles, live } = await capSetup();
  const run = (over, cut) => detect(live, { cfg: makeConfig(over), profiles, embedder: emb, store, cut });
  const edgeIds = live.filter((a) => a.start % 86400 === 30).map((a) => a.session_id);
  assert.equal(edgeIds.length, 60);
  const flagged = (r) => r.results.filter((x) => x.types.includes("OUTLIER")).map((x) => x.session_id);
  // without the key: every session against outlier_threshold, the cap-boundary ones marked
  const plain = await run({});
  assert.deepEqual(plain.thresholds, { outlier: 0.9, cluster: 0.97, cap_outlier: null });
  assert.deepEqual(plain.results.filter((x) => x.cap_boundary).map((x) => x.session_id), edgeIds);
  assert.ok(plain.results.every((x) => x.cap_boundary === true || !("cap_boundary" in x)));
  for (const x of plain.results) assert.equal(x.types.includes("OUTLIER"), x.nn_score < 0.9);
  assert.ok(plain.anomalies.every((a) => (a.cap_boundary === true) === edgeIds.includes(a.session_id)));
  // with it: the cap-boundary sessions against it, the others against outlier_threshold
  const both = await run({ outlier_threshold: 1, cap_outlier_threshold: -1 });
  assert.deepEqual(both.thresholds, { outlier: 1, cluster: 0.97, cap_outlier: -1 });
  assert.deepEqual(flagged(both), both.results.filter((x) => !x.cap_boundary && x.nn_score < 1).map((x) => x.session_id));
  const strict = await run({ outlier_threshold: -1, cap_outlier_threshold: 0.95 });
  assert.deepEqual(flagged(strict), plain.results.filter((x) => x.cap_boundary && x.nn_score < 0.95).map((x) => x.session_id));
  assert.ok(flagged(strict).length > 0);
  assert.equal(strict.anomalies.length, flagged(strict).length, "flagged cap-boundary sessions are reported like any other");
  // the settings the sessions were cut with decide, not cfg's: cut without a cap (or with a shorter idle gap) there are none
  for (const cut of [{ session_cap: 0, idle_gap: 1800 }, { session_cap: 86400, idle_gap: 30 }]) {
    const r = await run({ outlier_threshold: -1, cap_outlier_threshold: 0.95 }, cut);
    assert.deepEqual([r.results.filter((x) => x.cap_boundary).length, flagged(r).length], [0, 0], JSON.stringify(cut));
  }
  const capOff = await run({ session_cap: 0, outlier_threshold: -1, cap_outlier_threshold: 0.95 }, { session_cap: 86400, idle_gap: 1800 });
  assert.deepEqual(flagged(capOff), flagged(strict));
  // one cut per session (files cut in different ways loaded together): each session's own decides
  const mixed = live.map((_, i) => (i % 2 ? { session_cap: 0, idle_gap: 1800 } : { session_cap: 86400, idle_gap: 1800 }));
  const per = await run({ outlier_threshold: -1, cap_outlier_threshold: 0.95 }, mixed);
  const evenEdge = live.filter((a, i) => i % 2 === 0 && a.start % 86400 === 30).map((a) => a.session_id);
  assert.ok(evenEdge.length > 0 && evenEdge.length < edgeIds.length);
  assert.deepEqual(per.results.filter((x) => x.cap_boundary).map((x) => x.session_id), evenEdge);
  assert.deepEqual(flagged(per), flagged(strict).filter((id) => evenEdge.includes(id)));
  await assert.rejects(run({}, mixed.slice(1)), /one cut per session/);
  // and the scores never change
  assert.deepEqual(strict.results.map((x) => x.nn_score), plain.results.map((x) => x.nn_score));
});

// numpy's "linear" percentile, and tune's suggestion from scores
const pctl = (xs, p) => { const s = [...xs].sort((a, b) => a - b), k = ((s.length - 1) * p) / 100, f = Math.floor(k), c = Math.ceil(k);
  return f === c ? s[f] : s[f] + (s[c] - s[f]) * (k - f); };
const suggestOf = (xs) => Math.round((pctl(xs, 0.5) - 0.02) * 1e4) / 1e4;

test("tune: with a session cap, the outlier threshold from the other sessions and the cap-boundary one from theirs", async () => {
  const { store } = await capSetup();
  const rows = [...store.rows()], edge = (r) => store.meta(r).start % 86400 === 30;
  const loo = new Map(rows.map((r) => [r, store.looStats(r).best])); // against the whole baseline
  const looOf = (want) => rows.filter((r) => edge(r) === want).map((r) => loo.get(r));
  // no cap (or no cut given): one group, as before
  const off = tune(store, { cut: { session_cap: 0, idle_gap: 1800 } });
  assert.equal(off.suggested_outlier_threshold, suggestOf([...loo.values()]));
  assert.deepEqual([off.sampled, off.suggested_cap_outlier_threshold, "groups" in off, "cap_outlier_note" in off], [360, null, false, false]);
  const { loo: l1, ...r1 } = off, { loo: l2, ...r2 } = tune(store);
  assert.deepEqual(r1, r2);
  // with the cap: split by the cut's own cap and idle gap
  const on = tune(store, { cut: makeConfig() });
  assert.equal(on.suggested_outlier_threshold, suggestOf(looOf(false)));
  assert.equal(on.suggested_cap_outlier_threshold, suggestOf(looOf(true)));
  assert.ok(on.suggested_cap_outlier_threshold < off.suggested_outlier_threshold && off.suggested_outlier_threshold < on.suggested_outlier_threshold,
    "the cap-boundary sessions no longer drag the others' threshold down");
  assert.deepEqual([on.groups.other.sessions, on.groups.other.sampled, on.groups.cap_boundary.sessions, on.groups.cap_boundary.sampled], [180, 180, 180, 180]);
  assert.equal(on.groups.cap_boundary.loo_nn[0.5], pctl(looOf(true), 0.5));
  assert.equal(on.groups.other.loo_nn[50], pctl(looOf(false), 50));
  assert.equal(on.loo_nn[1], pctl([...loo.values()], 1), "loo_nn stays over the even sample (here every session)");
  assert.ok(!("cap_outlier_note" in on));
  // each group sampled on its own: every step-th of its rows, step = floor(n / maxQueries), each against the whole baseline;
  // the overall figures from the even sample of all rows (every floor(360 / 50) = 7th), as without the cap
  const few = tune(store, { cut: makeConfig(), maxQueries: 50 });
  assert.deepEqual([few.groups.other.sampled, few.groups.cap_boundary.sampled, few.sampled], [60, 60, 52]);
  const every3 = (want) => rows.filter((r) => edge(r) === want).filter((_, k) => k % 3 === 0).map((r) => loo.get(r));
  assert.equal(few.suggested_cap_outlier_threshold, suggestOf(every3(true)));
  assert.equal(few.suggested_outlier_threshold, suggestOf(every3(false)));
  const every7 = rows.filter((_, k) => k % 7 === 0).map((r) => loo.get(r));
  assert.deepEqual(few.loo, every7);
  assert.equal(few.loo_nn[50], pctl(every7, 50));
  const off50 = tune(store, { maxQueries: 50 });
  assert.deepEqual([few.loo, few.cross, few.loo_nn, few.cross_host_nn, few.sampled], [off50.loo, off50.cross, off50.loo_nn, off50.cross_host_nn, off50.sampled],
    "the cap changes only the groups and the suggestions");
  // the dense reference index agrees
  const flat = new FlatIndex(store.dim);
  flat.add(rows.map((r) => store.vector(r)), rows.map((r) => store.meta(r)));
  const ref = tune(flat, { cut: makeConfig() });
  assert.ok(Math.abs(ref.suggested_cap_outlier_threshold - on.suggested_cap_outlier_threshold) < 1e-4);
  assert.ok(Math.abs(ref.suggested_outlier_threshold - on.suggested_outlier_threshold) < 1e-4);
});

test("tune: with the cap on, the overall figures are the even sample's, not the two groups' samples pooled", () => {
  // 9,000 ordinary sessions (leave-one-out 0.95) after 3,000 cap-boundary ones (0.80): each group gets a sample of 3,000,
  // but sampled, loo_nn and the histograms' scores describe the baseline as it is, a quarter cap-boundary sessions
  const day0 = 1796083200, n = 12000, isEdge = (i) => i < 3000, calls = [];
  const index = {
    size: n, rows: () => Array.from({ length: n }, (_, i) => i).values(),
    meta: (i) => ({ entity: `10.0.${i % 200}.1`, start: day0 + i * 86400 + (isEdge(i) ? 30 : 9 * 3600) }),
    looStats: (i) => { calls.push(i); const v = isEdge(i) ? 0.8 : 0.95; return { best: v, bestCross: v }; },
  };
  const on = tune(index, { cut: makeConfig() });
  assert.equal(new Set(calls).size, calls.length, "each sampled row is searched once");
  assert.deepEqual([on.sampled, on.groups.other.sampled, on.groups.cap_boundary.sampled], [3000, 3000, 3000]);
  assert.equal(on.loo.filter((v) => v === 0.8).length / on.loo.length, 0.25);
  assert.deepEqual([on.loo_nn[50], on.cross_host_nn[50]], [0.95, 0.95]);
  assert.deepEqual([on.suggested_outlier_threshold, on.suggested_cap_outlier_threshold], [0.93, 0.78]);
  calls.length = 0;
  const off = tune(index, { cut: { session_cap: 0, idle_gap: 1800 } });
  assert.equal(calls.length, 3000);
  assert.deepEqual([off.loo, off.cross, off.loo_nn, off.sampled], [on.loo, on.cross, on.loo_nn, on.sampled]);
});

test("tune: too few cap-boundary sessions give no cap-boundary suggestion, with the reason; a baseline of nothing else uses all", async () => {
  const { store } = await capSetup({ servers: 16 }); // 48 cap-boundary sessions in the baseline
  const t = tune(store, { cut: makeConfig() });
  assert.deepEqual([t.suggested_cap_outlier_threshold, t.groups.cap_boundary.sessions, t.cap_outlier_note], [null, 48, capTuneNote(48)]);
  assert.equal(capTuneNote(48), "Not enough cap-boundary sessions in the baseline for a threshold of their own (48 of the 50 needed): "
    + "applying this result clears the cap-boundary threshold, so they use the outlier threshold.");
  // fewer than 10 other sessions: the outlier threshold comes from every session
  const only = new SparseVectorStore({ dim: store.dim });
  const keep = [...store.rows()].filter((r) => store.meta(r).start % 86400 === 30 || store.meta(r).entity === "10.30.0.1");
  only.add(keep.map((r) => store.vector(r)), keep.map((r) => store.meta(r)));
  const o = tune(only, { cut: makeConfig() });
  assert.equal(o.groups.other.sessions, 3);
  assert.equal(o.suggested_outlier_threshold, suggestOf([...only.rows()].map((r) => only.looStats(r).best)));
});

// ------------------------------------------------------------------ pattern matches for every session (0.5.0 WP1)
// The vectors of tests/fixtures/intel (hand-written expected outputs, also checked by tests/test_patterns.py).
const VECTORS = new URL("../../tests/fixtures/intel/", import.meta.url);
const vectors = (name) => JSON.parse(readFileSync(new URL(name, VECTORS), "utf8"));

test("P8: upload_dsts, the large_upload rule's external destinations sorted as text, absent when there are none", () => {
  for (const c of vectors("p8_upload_dsts.json").cases) {
    const fp = fingerprintAgg(c.agg, new ProfileStore(), makeConfig(c.config));
    if (c.expected === null) assert.ok(!Object.hasOwn(fp.features, "upload_dsts"), `${c.name}: ${c.why}`);
    else {
      assert.deepEqual(fp.features.upload_dsts, c.expected, `${c.name}: ${c.why}`);
      assert.equal(Object.keys(fp.features).at(-1), "upload_dsts");
    }
  }
});

test("P11: patternMatches gives triage's patterns in table order, with plain names and the table's ceilings", () => {
  for (const c of vectors("p11_patterns.json").matches) assert.deepEqual(patternMatches(c.signals, c.features), c.expected, `${c.name}: ${c.why}`);
  // listed_contact (threat intel, spec 4.2) is the last PATTERNS row, scored only in triage: never a per-session match
  assert.equal(Object.keys(PATTERNS).at(-1), "listed_contact");
  for (const c of vectors("p11_patterns.json").matches) {
    assert.ok(!patternMatches(c.signals, c.features).some((m) => m.key === "listed_contact"), c.name);
  }
  assert.ok(!PATTERN_SIGNAL_KINDS.has("listed_contact"));
});

test("P11: approvedOnDay before, on and after the expiry day, as the annotation's rule", () => {
  for (const c of vectors("p11_patterns.json").approved) {
    const cfg = makeConfig({ approved_sources: c.approved_sources });
    assert.equal(approvedOnDay(cfg, c.entity, c.start), c.expected, `${c.name}: ${c.why}`);
    const ap = annotateAnomaly({ entity: c.entity, start: c.start }, cfg).approved_source;
    assert.equal(Boolean(ap && !ap.expired), c.expected, c.name);
  }
});

test("P11: patternSummary from pattern_matches, from detect results, and with approved flags recorded", () => {
  const { summary: s } = vectors("p11_patterns.json");
  const cfg = makeConfig(s.config);
  assert.deepEqual(patternSummary(structuredClone(s.report), cfg), s.expected, s.why);
  // as analyseAll sees a run: the unflagged sessions' keys on detect results
  const results = s.report.pattern_matches.map((m) => ({ ...m, types: [] }));
  const fromResults = { anomalies: structuredClone(s.report.anomalies), results: [...results, { session_id: "x", entity: "10.0.0.99", start: 1, types: [] }] };
  assert.deepEqual(patternSummary(fromResults, cfg), s.expected);
  assert.deepEqual(notFlaggedMatches(fromResults.results, cfg).map((m) => [m.session_id, m.approved]),
    s.report.pattern_matches.map((m) => [m.session_id, m.entity === "10.0.0.9"]));
  // recorded: the approval each result carries (the worker keeps approved: true on a run's result), whatever cfg says
  const kept = fromResults.results.map((r) => (r.entity === "10.0.0.12" ? { ...r, approved: true } : r));
  assert.deepEqual(notFlaggedMatches(kept, cfg, { recorded: true }).map((m) => [m.session_id, m.approved]),
    s.report.pattern_matches.map((m) => [m.session_id, m.entity === "10.0.0.12"]));
  const recorded = structuredClone(s.report);
  for (const m of recorded.pattern_matches) m.approved = approvedOnDay(cfg, m.entity, m.start);
  assert.deepEqual(patternSummary(recorded, makeConfig()), s.expected);
});

test("catalogue: the app's copy is byte-identical to fortiprint/catalogue.json; the export is that file", () => {
  const app = readFileSync(new URL("../src/engine/generated/catalogue.json", import.meta.url));
  const pkg = readFileSync(new URL("../../fortiprint/catalogue.json", import.meta.url));
  assert.ok(app.equals(pkg), "the two catalogue files differ: copy fortiprint/catalogue.json over the app's");
  assert.deepEqual(CATALOGUE, JSON.parse(pkg.toString("utf8")));
  assert.deepEqual(CATALOGUE.routine_patterns, ["management_service_access"]);
});

test("detect: results carry their pattern keys only when they have one; on the demo the flagged ones equal triage's", async () => {
  const DEMO = demoDir();
  const cfg = makeConfig();
  const nets = new NetClassifier(cfg.internal_nets);
  const toAggs = (p) => sessionize(parseText(readFileSync(p, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
  const emb = new HashingEmbedder();
  const store = new SparseVectorStore({ dim: emb.dim });
  const profiles = await buildBaseline(toAggs(`${DEMO}/baseline.log`), cfg, emb, store);
  const report = analyseAll(await detect(toAggs(`${DEMO}/live.log`), { cfg, profiles, embedder: emb, store }));
  const byId = new Map(report.results.map((r) => [r.session_id, r]));
  for (const r of report.results) assert.ok(!Object.hasOwn(r, "patterns") || r.patterns.length > 0);
  for (const a of report.anomalies) {
    assert.deepEqual(new Set(byId.get(a.session_id).patterns), new Set(a.analysis.attack_assessment.patterns.map((p) => p.key)), a.entity);
  }
  assert.deepEqual(report.results.filter((r) => r.patterns).length, 6, "the demo's six anomalies; no unflagged session has a pattern");
  assert.deepEqual(report.patterns, patternSummary(report, cfg));
  assert.deepEqual(report.patterns.rows.filter((r) => r.flagged).map((r) => [r.key, r.flagged, r.sources]), [
    ["horizontal_scanning", 1, 1], ["lateral_movement", 1, 1], ["management_service_access", 6, 6], ["command_and_control", 4, 4],
    ["exfiltration", 1, 1]]);
  assert.deepEqual(report.pattern_matches, []);
  // an unflagged session with a pattern: detect lists it (the Python report's shape), the summary counts it
  const D0 = Date.UTC(2026, 11, 1) / 1000;
  const cfg2 = makeConfig({ outlier_threshold: -1 });
  const store2 = new SparseVectorStore({ dim: emb.dim });
  const base = [0, 1, 2, 3].map((d) => aggAt("10.30.0.1", D0 + d * 86400 + 9 * 3600, [["10.40.0.1", "443/tcp"], ["10.40.0.2", "80/tcp"]]));
  const prof2 = await buildBaseline(base, cfg2, emb, store2);
  const live = aggAt("10.30.0.1", D0 + 5 * 86400 + 9 * 3600, [["10.40.0.1", "443/tcp"], ["10.40.0.9", "1433/tcp"]]);
  const rep2 = analyseAll(await detect([live], { cfg: cfg2, profiles: prof2, embedder: emb, store: store2 }), { cfg: cfg2 });
  assert.deepEqual(rep2.pattern_matches, notFlaggedMatches(rep2.results, cfg2));
  assert.deepEqual(rep2.pattern_matches.map((m) => [m.session_id, m.patterns, m.approved]), [[live.session_id, ["management_service_access"], false]]);
  assert.deepEqual([rep2.anomalies.length, rep2.patterns.not_flagged_sessions], [0, 1]);
});

test("the worker run keeps results[].patterns, run.patterns and run.app_version; the exports list unflagged matches", async () => {
  const { EngineHost, RUN_CSV_COLUMNS, parseCsvRows } = await import("../src/worker/host.js");
  const { APP_VERSION } = await import("../src/engine/version.js");
  const D0 = Date.UTC(2026, 11, 1) / 1000;
  const params = { idle_gap: 1800, window: 900, min_flows: 5, session_cap: 86400, sources: "internal", internal_nets: makeConfig().internal_nets };
  const file = (name, aggs) => { const b = Buffer.from(JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
    return { name, data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
  const base = [0, 1, 2, 3].map((d) => aggAt("10.30.0.1", D0 + d * 86400 + 9 * 3600, [["10.40.0.1", "443/tcp"], ["10.40.0.2", "80/tcp"]]));
  // the same host's first permitted MSSQL connection: new management-service access, not flagged (threshold -1)
  const live = aggAt("10.30.0.1", D0 + 5 * 86400 + 9 * 3600, [["10.40.0.1", "443/tcp"], ["10.40.0.9", "1433/tcp"]]);
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "wp1-patterns" });
  await host.call("setConfig", { cfg: { outlier_threshold: -1, approved_sources: [{ cidr: "10.30.0.1/32", purpose: "test", owner: "IT", expires: "" }] } });
  await host.call("loadFiles", { purpose: "baseline", files: [file("b.json", base)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: [file("l.json", [live])] });
  const { run } = await host.call("detect", { learn: true });
  assert.equal(run.app_version, APP_VERSION);
  assert.deepEqual([run.anomalies.length, run.results[0].patterns, run.learned], [0, ["management_service_access"], 1],
    "listed, not flagged, and learned as clean as before");
  const row = run.patterns.rows.find((r) => r.key === "management_service_access");
  assert.deepEqual([row.flagged, row.not_flagged, row.not_flagged_approved, run.patterns.not_flagged_sessions], [0, 1, 1, 1]);
  const csv = parseCsvRows((await host.call("exportRun", { format: "csv" })).text);
  assert.deepEqual(RUN_CSV_COLUMNS.slice(-2), ["patterns_not_flagged", "campaign"]);
  assert.deepEqual([csv[0].patterns, csv[0].patterns_not_flagged], ["", "new management-service access"]);
  const json = JSON.parse((await host.call("exportRun", { format: "json" })).text);
  assert.deepEqual(json.pattern_matches, [{ session_id: live.session_id, entity: "10.30.0.1", start: live.start, end: live.end,
    nn_score: pyRound(run.results[0].nn_score, 4), patterns: ["management_service_access"], approved: true }]);
  assert.deepEqual(json.patterns, run.patterns);
  assert.equal(run.results[0].approved, true, "the approval found at detection is kept on the run's result");
  // a run without pattern data (made before 0.5.0) exports none rather than an empty list, and its CSV has no
  // patterns_not_flagged column: an empty cell there would read as "no pattern", not "not computed"
  host.run = { ...host.run, patterns: undefined, results: host.run.results.map(({ patterns, approved, ...r }) => r) };
  assert.ok(!("pattern_matches" in JSON.parse((await host.call("exportRun", { format: "json" })).text)));
  const oldCsv = (await host.call("exportRun", { format: "csv" })).text;
  assert.equal(oldCsv.split("\n")[0], RUN_CSV_COLUMNS.filter((c) => c !== "patterns_not_flagged").join(","));
  assert.ok(!Object.hasOwn(parseCsvRows(oldCsv)[0], "patterns_not_flagged"));
  assert.equal(parseCsvRows(oldCsv)[0].entity, "10.30.0.1");
});

test("the JSON export's pattern_matches keep the approval recorded at detection: an approved list edited later changes neither them nor run.patterns", async () => {
  const { EngineHost } = await import("../src/worker/host.js");
  const D0 = Date.UTC(2026, 11, 1) / 1000;
  const params = { idle_gap: 1800, window: 900, min_flows: 5, session_cap: 86400, sources: "internal", internal_nets: makeConfig().internal_nets };
  const file = (name, aggs) => { const b = Buffer.from(JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
    return { name, data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
  const base = [0, 1, 2, 3].map((d) => aggAt("10.30.0.1", D0 + d * 86400 + 9 * 3600, [["10.40.0.1", "443/tcp"], ["10.40.0.2", "80/tcp"]]));
  const live = aggAt("10.30.0.1", D0 + 5 * 86400 + 9 * 3600, [["10.40.0.1", "443/tcp"], ["10.40.0.9", "1433/tcp"]]);
  const APPROVED = [{ cidr: "10.30.0.1/32", purpose: "test", owner: "IT", expires: "" }];
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "wp1-patterns-approved" });
  await host.call("setConfig", { cfg: { outlier_threshold: -1 } });
  await host.call("loadFiles", { purpose: "baseline", files: [file("b.json", base)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: [file("l.json", [live])] });
  // [approved pattern_matches, the summary's not_flagged_approved] of the JSON export
  const exported = async () => {
    const j = JSON.parse((await host.call("exportRun", { format: "json" })).text);
    assert.deepEqual(j.patterns, host.run.patterns);
    return [j.pattern_matches.filter((m) => m.approved).length, j.patterns.rows.find((r) => r.key === "management_service_access").not_flagged_approved];
  };
  // no approved list at detection; the source is approved afterwards (no re-score): the run still counts it not approved
  const { run } = await host.call("detect", { learn: false });
  assert.deepEqual([run.patterns.not_flagged_sessions, Object.hasOwn(run.results[0], "approved")], [1, false]);
  assert.deepEqual(await exported(), [0, 0]);
  await host.call("setConfig", { cfg: { approved_sources: APPROVED } });
  assert.deepEqual(await exported(), [0, 0], "approving the source later changes neither");
  // a re-score records the approval with the list as it is now
  const { run: re } = await host.call("detect", { rescore: true });
  assert.equal(re.results[0].approved, true);
  assert.deepEqual(await exported(), [1, 1]);
  // and removing the entry afterwards changes neither again
  await host.call("setConfig", { cfg: { approved_sources: [] } });
  assert.deepEqual(await exported(), [1, 1], "removing the entry later changes neither");
});
