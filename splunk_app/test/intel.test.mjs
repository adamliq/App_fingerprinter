// Threat intel in the browser engine (spec 3.2-3.6, 4.2-4.5): the JS engine against the hand-checked vectors P1-P7, P9 and
// P10 (tests/fixtures/intel, which tests/test_intel.py checks the Python engine against: the same files, the same checks),
// the Settings text of the two lists read back, and the engine's independence from the built-in table (intel.js takes the
// entries and egress ranges as data).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  canonAddr, canonRange, classify, intelListProblem, ignoreProblem, typedEntries, ignoreRules, buildLookupEntries, guardRanges,
  matchRun, attachIntel, intelSources, runIntel, contactsFromFlows, makeConfig, validateConfig, heuristicAnalysis, buildPrompt,
  promptIntel, promptNotes, postCheck, SYSTEM_PROMPT, AI_LIST_CONTEXT, serviceOf, BLOCKED_ACTIONS, parseIntelList,
  parseIntelIgnore, formatIntelList, formatIntelIgnore, parseAddr, intelPopularity, ProfileStore,
} from "../src/engine/index.js";
import { compressV6 } from "../src/engine/net.js";
import { builtinEntries } from "../src/engine/intel_table.js";

const FIX = new URL("../../tests/fixtures/intel/", import.meta.url);
const vectors = (name) => JSON.parse(readFileSync(new URL(name, FIX), "utf8")).cases;
const clone = (x) => structuredClone(x);

/** Maps as plain objects (matchRun's sessions), recursively. */
function plain(x) {
  if (x instanceof Map) return Object.fromEntries([...x].map(([k, v]) => [k, plain(v)]));
  if (Array.isArray(x)) return x.map(plain);
  if (x && typeof x === "object") return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, plain(v)]));
  return x;
}

/** Every key of exp equals in got (recursively); lists have the same length and match element by element (subset in test_intel.py). */
function subset(got, exp, path = "$") {
  if (exp && typeof exp === "object" && !Array.isArray(exp)) {
    assert.ok(got && typeof got === "object" && !Array.isArray(got), `${path}: ${JSON.stringify(got)} is not an object`);
    for (const [k, v] of Object.entries(exp)) {
      assert.ok(Object.hasOwn(got, k), `${path}.${k} missing`);
      subset(got[k], v, `${path}.${k}`);
    }
  } else if (Array.isArray(exp)) {
    assert.ok(Array.isArray(got) && got.length === exp.length, `${path}: ${JSON.stringify(got)} != ${JSON.stringify(exp)}`);
    exp.forEach((e, i) => subset(got[i], e, `${path}[${i}]`));
  } else {
    assert.strictEqual(got, exp, `${path}: ${JSON.stringify(got)} != ${JSON.stringify(exp)}`);
  }
}

// ------------------------------------------------------------------ helpers shared by the vector files (as in test_intel.py)
const agg = (d) => {
  const edges = (d.edges || []).map((e) => ({ dst: e[0], service: e[1], internal: false, flows: e[2], blocked: e[3], sent: e[4],
                                              rcvd: e[5], first: e[6], last: e[7] }));
  return { session_id: d.session_id, entity: d.entity, start: d.start, end: d.end, flows: edges.reduce((s, e) => s + e.flows, 0), edges };
};
const entry = (d) => {
  const e = { source: "typed", label: "your list", key: d.entry, entry: null, v: 4, kind: "exact", weight: null, confidence: "normal",
              shared: false, description: null, ...d };
  if (!("v" in d)) e.v = e.entry.includes(":") ? 6 : 4;
  if (!("kind" in d)) e.kind = e.entry.includes("/") ? "range" : "exact";
  return e;
};
const addrText = (v, n) => (v === 4 ? [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join(".")
  : compressV6(Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(16 * (7 - i))) & 0xffffn))));
const plus = (first, i) => { const a = parseAddr(first); return addrText(a.v, a.n + BigInt(i)); };
const genAddresses = (spec) => spec.flatMap(([first, n]) => Array.from({ length: n }, (_, i) => plus(first, i)));
const flow = ([ts, srcip, dstip, dstport, proto, action, sentbyte, rcvdbyte]) => ({
  ts, srcip, dstip, dstport, proto, action, sentbyte, rcvdbyte, duration: 0, user: "", service: serviceOf(dstport, proto),
  blocked: BLOCKED_ACTIONS.has(action),
});
const why = (c) => `${c.name}: ${c.why}`;

// ------------------------------------------------------------------ P1 built-in entries
test("P1: the built-in entries", () => {
  for (const c of vectors("p1_builtin.json")) {
    const es = builtinEntries();
    let got;
    if (c.fn === "ids") {
      got = { count: es.length, first: es[0].key, last: es[es.length - 1].key, v6: es.filter((e) => e.v === 6).length,
              kinds: [...new Set(es.map((e) => e.kind))].sort() };
    } else if (c.fn === "shared") got = es.filter((e) => e.shared).map((e) => e.key);
    else { const { entry: _, ...rest } = es.find((e) => e.key === c.key); got = rest; }
    assert.deepStrictEqual(got, c.expected, why(c));
  }
});

// ------------------------------------------------------------------ P2 canonical addresses
test("P2: canonical addresses, ranges and entry classes", () => {
  const cases = vectors("p2_canon.json");
  assert.ok(cases.length >= 60);
  for (const c of cases) {
    const got = c.fn === "canon_addr" ? canonAddr(c.input) : c.fn === "canon_range" ? canonRange(c.input) : classify(c.input, c.dash || false);
    assert.deepStrictEqual(got, c.expected, why(c));
  }
});

// ------------------------------------------------------------------ P3 lists
const cfgInput = (d) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v && typeof v === "object" && !Array.isArray(v) && "repeat" in v
  ? Array.from({ length: v.repeat[1] }, () => v.repeat[0]) : v]));
function ignoredOn(c) {
  const e = typedEntries([c.entry], 1, []).entries;
  const a = agg({ session_id: "s1", entity: "10.10.1.5", start: c.start, end: c.start + 60,
                  edges: [[c.entry.entry, "443/tcp", 3, 0, 100, 100, c.start, c.start + 60]] });
  return matchRun([a], e, ignoreRules([c.ignore]), makeConfig()).sessions.get("s1")[0].ignored;
}
test("P3: typed lists, ignore rules and their settings", () => {
  for (const c of vectors("p3_lists.json")) {
    let got;
    if (c.fn === "list_problem") got = intelListProblem(c.input);
    else if (c.fn === "ignore_problem") got = ignoreProblem(c.input);
    else if (c.fn === "validate") got = validateConfig(makeConfig(cfgInput(c.input)));
    else if (c.fn === "typed_entries") got = typedEntries(c.input, c.min_weight, c.egress);
    else if (c.fn === "ignore_rules") got = ignoreRules(c.input).map((r) => ({ entry: r.entry, reason: r.reason, expires: r.expires }));
    else got = ignoredOn(c);
    assert.deepStrictEqual(got, c.expected, why(c));
  }
});

// ------------------------------------------------------------------ P4 lookup rows
test("P4: lookup rows", () => {
  for (const c of vectors("p4_lookup.json")) {
    const got = buildLookupEntries(c.rows, c.lookup_name, c.fetched_at, c.max_age_days, c.min_weight, c.egress, c.label ?? null);
    if (c.project) got.entries = got.entries.map((e) => c.project.map((k) => e[k]));
    assert.deepStrictEqual(got, c.expected, why(c));
  }
});

// ------------------------------------------------------------------ P5 range guard
test("P5: the range guard", () => {
  for (const c of vectors("p5_guard.json")) {
    const got = guardRanges(c.ranges.map((r) => entry({ entry: r })), genAddresses(c.addresses), new Set(c.exact));
    got.kept = got.kept.map((e) => e.entry);
    assert.deepStrictEqual(got, c.expected, why(c));
  }
});

// ------------------------------------------------------------------ P6 matching, attaching, guard + matching
const p6Match = (c) => matchRun(c.aggs.map(agg), c.entries.map(entry), ignoreRules(c.ignore), makeConfig(c.config),
  { contacts: c.contacts, pop: c.pop, flagged: c.flagged, learned: c.learned });
test("P6: matching, attaching and a run's intel", () => {
  for (const c of vectors("p6_match.json")) {
    if (c.fn === "match_run") subset(plain(p6Match(c)), c.expected, why(c));
    else if (c.fn === "popularity") {
      const ps = ProfileStore.fromJSON({ hosts: {}, peer_sources: c.peer_sources });
      assert.deepStrictEqual(intelPopularity(ps, c.addresses), c.expected, why(c));
      assert.deepStrictEqual([...ps.peerSources.keys()], Object.keys(c.peer_sources), why(c));
    } else if (c.fn === "attach") {
      const res = p6Match(c), report = clone(c.report);
      attachIntel(report, { sessions: res.sessions, intel: res.run });
      const { results_without_intel: without, ...exp } = c.expected;
      subset({ anomalies: report.anomalies, results: report.results }, exp, why(c));
      assert.deepStrictEqual(report.results.filter((r) => !("intel" in r)).map((r) => r.session_id), without, why(c));
    } else {
      const cfg = makeConfig(c.config), prep = intelSources(cfg, { builtin: null, egress: [] });
      const built = runIntel(c.aggs.map(agg), { anomalies: c.anomalies }, prep, cfg, { contacts: c.contacts, pop: c.pop, learned: c.learned });
      subset(plain(built), c.expected, why(c));
    }
  }
});

// ------------------------------------------------------------------ P7 contacts over every flow
function p7Flows(c) {
  const out = c.flows.map(flow);
  for (const g of c.gen || []) {
    const end = (v, i) => (v && typeof v === "object" ? plus(v.from, i) : v);
    for (let i = 0; i < g.n; i++) out.push(flow([g.ts, end(g.src, i), end(g.dst, i), g.port, g.proto, g.action, g.sent, g.rcvd]));
  }
  return out;
}
test("P7: contacts over every parsed flow", () => {
  for (const c of vectors("p7_contacts.json")) {
    const got = contactsFromFlows(p7Flows(c), c.entries.map(entry), makeConfig(c.config), c.hosts);
    got.row_count = got.rows.length;
    const classes = {};
    for (const r of got.rows) { const k = String(r.x * 2 + (r.dir === "out" ? 0 : 1)); classes[k] = (classes[k] || 0) + 1; }
    const { classes: expClasses, ...exp } = c.expected;
    if (expClasses) assert.deepStrictEqual(classes, expClasses, why(c));
    subset(got, exp, why(c));
  }
});

// ------------------------------------------------------------------ P9 triage with intel
const intelContext = (context) => {
  const i = context.findIndex((x) => x.startsWith("Threat intel:") || x === AI_LIST_CONTEXT);
  return i < 0 ? [] : context.slice(i);
};
/** The case's anomaly; with `match` it holds no intel yet and is matched and attached from its session's edges first (p9_anomaly). */
function p9Anomaly(c) {
  const a = clone(c.anomaly);
  if (c.match) {
    const res = matchRun(c.match.aggs.map(agg), c.match.entries.map(entry), [], makeConfig({}), { flagged: [a.session_id] });
    attachIntel({ anomalies: [a] }, { sessions: res.sessions, intel: res.run });
  }
  return a;
}
test("P9: triage with intel matches", () => {
  const cases = vectors("p9_triage.json");
  assert.ok(cases.length >= 25);
  for (const c of cases) {
    const an = heuristicAnalysis(p9Anomaly(c)), exp = c.expected;
    subset(an.attack_assessment, exp.attack_assessment, why(c));
    assert.deepStrictEqual(intelContext(an.context), exp.context_intel, why(c));
    assert.strictEqual(an.recommended_actions.find((x) => x.startsWith("Check what")) ?? null, exp.intel_action, why(c));
    if (exp.context) assert.deepStrictEqual(an.context, exp.context, why(c));
  }
});

// ------------------------------------------------------------------ P10 prompt, SYSTEM_PROMPT, post_check
const promptEvidence = (p) => JSON.parse(p.split("SESSION EVIDENCE (JSON):\n")[1].split("\n\n")[0]);
test("P10: the prompt's intel, the notes, the system prompt and postCheck", () => {
  for (const c of vectors("p10_prompt.json")) {
    if (c.fn === "prompt_intel") assert.deepStrictEqual(promptIntel(clone(c.input)), c.expected, why(c));
    else if (c.fn === "evidence") {
      const ev = promptEvidence(buildPrompt(clone(c.anomaly)));
      assert.deepStrictEqual(Object.keys(ev), c.expected.keys, why(c));
      if (c.expected.intel) assert.deepStrictEqual(ev.intel, c.expected.intel, why(c));
    } else if (c.fn === "notes") {
      assert.deepStrictEqual(promptNotes(c.anomaly).filter((x) => x.startsWith("THREAT INTEL")), c.expected, why(c));
    } else if (c.fn === "system_prompt") {
      for (const s of c.expected) assert.ok(SYSTEM_PROMPT.includes(s), why(c));
    } else {
      assert.deepStrictEqual(postCheck(clone(c.answer), c.anomaly === null ? null : clone(c.anomaly)), c.expected, why(c));
    }
  }
});

// ------------------------------------------------------------------ the Settings text of the two lists
test("the two intel lists read back from their Settings text", () => {
  const list = [{ entry: "203.0.113.7", label: "", weight: null }, { entry: "198.51.100.0/24", label: "feed a, b", weight: 80 },
                { entry: "2001:db8::/32", label: "", weight: 0 }, { entry: "203.0.113.9", label: "feed", weight: null }];
  const text = formatIntelList(list);
  assert.strictEqual(text, "203.0.113.7\n198.51.100.0/24, feed a, b, 80\n2001:db8::/32, , 0\n203.0.113.9, feed");
  assert.deepStrictEqual(parseIntelList(text), { entries: list, errors: [] });
  const ign = [{ entry: "203.0.113.7", reason: "lab", expires: "2027-01-31" }, { entry: "c261455:142", reason: "cdn, shared", expires: "" }];
  const itext = formatIntelIgnore(ign);
  assert.strictEqual(itext, "203.0.113.7, lab, 2027-01-31\nc261455:142, cdn, shared");
  assert.deepStrictEqual(parseIntelIgnore(itext), { entries: ign, errors: [] });
  const bad = parseIntelList("10.0.0.0/8\n203.0.113.7, x, 101");
  assert.deepStrictEqual(bad.entries, []);
  assert.strictEqual(bad.errors.length, 2);
  assert.match(bad.errors[0], /10\.0\.0\.0\/8 is a private or reserved range/);
  assert.match(bad.errors[1], /weight must be a whole number from 0 to 100/);
});

test("a label with a comma and no weight, and a reason with a comma and no expiry, read back unchanged", () => {
  // the last part of a label or reason would otherwise read as the weight or the expiry (an ignore entry that then
  // expires without warning): the text keeps an empty weight or expiry part
  const list = [{ entry: "203.0.113.7", label: "partner, feed", weight: null }, { entry: "203.0.113.8", label: "a, 80", weight: null },
                { entry: "203.0.113.9", label: "ends with,", weight: null }, { entry: "203.0.113.10", label: "a, b", weight: 5 }];
  const text = formatIntelList(list);
  assert.strictEqual(text, "203.0.113.7, partner, feed,\n203.0.113.8, a, 80,\n203.0.113.9, ends with,,\n203.0.113.10, a, b, 5");
  assert.deepStrictEqual(parseIntelList(text), { entries: list, errors: [] });
  assert.deepStrictEqual(parseIntelList("203.0.113.7, partner, feed,"), { entries: [list[0]], errors: [] });
  const ign = [{ entry: "203.0.113.7", reason: "ticket, 2026-01-01", expires: "" }, { entry: "203.0.113.8", reason: "cdn,", expires: "" },
               { entry: "203.0.113.9", reason: "ticket, 2026-01-01", expires: "2027-01-31" }, { entry: "c261455:142", reason: "2026-01-01", expires: "" }];
  const itext = formatIntelIgnore(ign);
  assert.strictEqual(itext, "203.0.113.7, ticket, 2026-01-01,\n203.0.113.8, cdn,,\n203.0.113.9, ticket, 2026-01-01, 2027-01-31\nc261455:142, 2026-01-01");
  assert.deepStrictEqual(parseIntelIgnore(itext), { entries: ign, errors: [] });
  // a stored label or reason with a line break stays on its line
  assert.deepStrictEqual(parseIntelList(formatIntelList([{ entry: "203.0.113.7", label: "a\nb", weight: null }])).entries,
                         [{ entry: "203.0.113.7", label: "a b", weight: null }]);
  assert.deepStrictEqual(parseIntelIgnore(formatIntelIgnore([{ entry: "203.0.113.7", reason: "a\r\nb, 2026-01-01", expires: "" }])).entries,
                         [{ entry: "203.0.113.7", reason: "a b, 2026-01-01", expires: "" }]);
  // seeded random labels and reasons: entry, weight and expiry read back unchanged, the text is its own fixed point, and a
  // label or reason reads back with each comma-separated part trimmed
  let seed = 7;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const pieces = ["a", "b c", " ", ",", ", ", "2026-01-01", "80", "", "x\ny", "2027-12-31 ", " 5"];
  const text1 = () => Array.from({ length: 1 + rnd(5) }, () => pieces[rnd(pieces.length)]).join("");
  const norm = (s) => s.replace(/[\r\n]+/g, " ").split(",").map((x) => x.trim()).join(", ").trim();
  for (let i = 0; i < 400; i++) {
    const label = text1(), weight = [null, 0, 80, 100][rnd(4)];
    const reason = `r${text1()}`, expires = ["", "2027-01-31"][rnd(2)];
    const l = [{ entry: "203.0.113.7", label, weight }], g = [{ entry: "203.0.113.7", reason, expires }];
    const pl = parseIntelList(formatIntelList(l)), pg = parseIntelIgnore(formatIntelIgnore(g));
    assert.deepStrictEqual(pl, { entries: [{ entry: "203.0.113.7", label: norm(label), weight }], errors: [] }, JSON.stringify(l));
    assert.deepStrictEqual(pg, { entries: [{ entry: "203.0.113.7", reason: norm(reason), expires }], errors: [] }, JSON.stringify(g));
    assert.strictEqual(formatIntelList(pl.entries), formatIntelList([{ ...l[0], label: norm(label) }]));
    assert.strictEqual(formatIntelIgnore(pg.entries), formatIntelIgnore([{ ...g[0], reason: norm(reason) }]));
    assert.strictEqual(formatIntelList(parseIntelList(formatIntelList(pl.entries)).entries), formatIntelList(pl.entries));
  }
});

test("the engine takes the built-in table as data: intel.js never imports it", () => {
  const src = readFileSync(new URL("../src/engine/intel.js", import.meta.url), "utf8");
  assert.ok(!/\b(import|require)\b[^;\n]*(intel_table|generated\/)/.test(src));
  assert.deepStrictEqual([...src.matchAll(/^import .* from "(.*)";$/gm)].map((m) => m[1]), ["./net.js"]);
});
