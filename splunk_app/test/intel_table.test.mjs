// The built-in indicator table (CISA rule 261455): the browser copy (src/engine/generated/intel_c261455.json, wp-r18-v1)
// decodes to the same table as the Python module (fortiprint/intel/compiled/c261455.py), hashes to its digest, holds the
// frozen ids, and is imported only by the engine host.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { r18, decodeTable, builtinTable, builtinEntries, builtinTableInfo, builtinTag, builtinDigest, egressRanges, ENCODING, BUILTIN_LABEL }
  from "../src/engine/intel_table.js";
import { sha256Hex, canonicalJson } from "../src/engine/campaigns.js";
import { EngineHost } from "../src/worker/host.js";
import * as esbuild from "esbuild";

const appRoot = new URL("..", import.meta.url).pathname;
const repo = new URL("../..", import.meta.url).pathname;
const JSON_PATH = join(appRoot, "src/engine/generated/intel_c261455.json");
const wrapper = () => JSON.parse(readFileSync(JSON_PATH, "utf8"));
const FIXTURE = JSON.parse(readFileSync(join(repo, "tests/fixtures/intel/c261455_ids.json"), "utf8"));
// tools/check_package.mjs's IPv4 literal: a "." after the four numbers belongs to them only when a word character follows
const IPV4 = /(?<![\w.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?!\w|\.\w)/g;

/** A Python string literal of the generated module ('...' or "..."; only the escapes repr writes for ASCII text). */
function pyString(lit) {
  const q = lit[0];
  assert.ok((q === "'" || q === '"') && lit.endsWith(q) && lit.length >= 2, `not a plain string literal: ${lit.slice(0, 40)}`);
  const body = lit.slice(1, -1);
  let out = "";
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c !== "\\") { assert.notEqual(c, q, `unescaped quote in ${lit.slice(0, 40)}`); out += c; continue; }
    const e = body[++i];
    if (e === "\\" || e === "'" || e === '"') out += e;
    else if (e === "n") out += "\n";
    else if (e === "t") out += "\t";
    else if (e === "r") out += "\r";
    else if (e === "x") { out += String.fromCharCode(parseInt(body.slice(i + 1, i + 3), 16)); i += 2; }
    else throw new Error(`escape \\${e} in ${lit.slice(0, 40)}`);
  }
  return out;
}
/** DIGEST and TEXT of fortiprint/intel/compiled/c261455.py, read as text (never run). */
function pythonModule() {
  const src = readFileSync(join(repo, "fortiprint/intel/compiled/c261455.py"), "utf8");
  const digest = src.match(/^DIGEST = "([0-9a-f]{64})"$/m)[1];
  const block = src.match(/^TEXT = \(\n([\s\S]*?)\n\)$/m)[1];
  const text = block.split("\n").map((l) => pyString(l.trim())).join("");
  assert.match(src, /^TABLE = json\.loads\(TEXT\)$/m);
  return { digest, text };
}

test("intel table: the decoded browser copy's canonical JSON hashes to its digest and equals the Python module's TEXT", () => {
  const w = wrapper();
  assert.deepEqual(Object.keys(w).sort(), ["digest", "encoding", "prefix", "table"]);
  assert.equal(w.encoding, ENCODING);
  assert.equal(w.prefix, "c261455");
  const t = decodeTable(w);
  const text = canonicalJson(t);
  assert.equal(sha256Hex(text), w.digest);
  const py = pythonModule();
  assert.equal(py.digest, w.digest, "the two outputs carry the same digest");
  assert.equal(text, py.text, "the decoded table is the Python module's TEXT, byte for byte");
  assert.equal(builtinDigest(), w.digest);
  assert.equal(builtinTag(), `c261455@${w.digest.slice(0, 12)}`);
  // the file is the generator's output (json.dumps sort_keys, indent 1, ASCII, a final newline)
  const sortKeys = (o) => (Array.isArray(o) ? o.map(sortKeys)
    : o !== null && typeof o === "object" ? Object.fromEntries(Object.keys(o).sort().map((k) => [k, sortKeys(o[k])])) : o);
  const raw = readFileSync(JSON_PATH, "utf8");
  assert.equal(raw, `${JSON.stringify(sortKeys(w), null, 1)}\n`);
  assert.ok(/^[\x0a\x20-\x7e]*$/.test(raw));
});

test("intel table: 209 indicators, ids c261455:87 ... c261455:295 as frozen, shared egress 131, 138, 139, 140", () => {
  const t = builtinTable();
  assert.equal(t.format, 1);
  assert.equal(t.prefix, "c261455");
  assert.equal(t.confidence, "low");
  assert.equal(t.indicators.length, 209);
  t.indicators.forEach((i, k) => assert.equal(i.id, `c261455:${87 + k}`));
  assert.deepEqual(t.indicators.map((i) => [i.id, i.value]), FIXTURE.pairs, "the (id, value) pairs are the frozen ones");
  assert.equal(FIXTURE.prefix, "c261455");
  assert.equal(FIXTURE.rule_sha256, t.provenance.sha256);
  assert.deepEqual(t.indicators.filter((i) => i.shared_egress).map((i) => i.id), ["c261455:131", "c261455:138", "c261455:139", "c261455:140"]);
  assert.equal(t.indicators.filter((i) => i.version === 4).length, 207);
  assert.equal(t.indicators.filter((i) => i.version === 6).length, 2);
  for (const i of t.indicators) {
    assert.deepEqual(Object.keys(i).sort(), ["id", "shared_egress", "value", "version"]);
    assert.equal(i.version, i.value.includes(":") ? 6 : 4, i.id);
  }
  assert.deepEqual(Object.keys(t).sort(), ["confidence", "egress", "format", "indicators", "not_observable", "prefix", "provenance", "rule"]);
  assert.deepEqual(Object.keys(t.provenance).sort(), ["author", "incident", "retrieved", "rule_id", "sha256", "tlp"]);
  assert.deepEqual(Object.keys(t.rule).sort(), ["author", "date", "falsepositives", "id", "incident", "level", "modified", "status", "title", "tlp"]);
  assert.equal(t.rule.title, "Detects ARTEX Framework IOCs and TTPs");
  assert.equal(t.provenance.tlp, "CLEAR");
  assert.equal(t.not_observable.length, 3);
  assert.ok(!/https?:\/\//.test(canonicalJson(t)), "the table carries no URL");
  assert.throws(() => { t.indicators[0].value = "x"; }, TypeError, "the shared copy is frozen");
});

test("intel table: the egress ranges are fortiprint/intel/egress.py's EGRESS, in its order", () => {
  const src = readFileSync(join(repo, "fortiprint/intel/egress.py"), "utf8");
  const tuple = src.match(/^EGRESS = \(([\s\S]*?)\)$/m)[1];
  const py = [...tuple.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  assert.equal(py.length, 7);
  assert.deepEqual(egressRanges(), py);
  assert.deepEqual(builtinTable().egress, py);
});

test("intel table: builtinEntries gives the shared entry model (fresh objects), builtinTableInfo what a run records", () => {
  const e = builtinEntries();
  assert.equal(e.length, 209);
  assert.deepEqual(e[44], { source: "builtin", label: "CISA ARTEX", key: "c261455:131", entry: FIXTURE.pairs[44][1], v: 4, kind: "exact",
    weight: null, confidence: "low", shared: true, description: null });
  assert.equal(BUILTIN_LABEL, "CISA ARTEX");
  const v6 = e.filter((x) => x.v === 6);
  assert.deepEqual(v6.map((x) => x.key), ["c261455:196", "c261455:197"]);
  for (const x of e) assert.deepEqual(Object.keys(x), ["source", "label", "key", "entry", "v", "kind", "weight", "confidence", "shared", "description"]);
  e[0].entry = "changed";
  assert.equal(builtinEntries()[0].entry, FIXTURE.pairs[0][1], "each call gives fresh objects");
  const w = wrapper();
  assert.deepEqual(builtinTableInfo(), { tag: `c261455@${w.digest.slice(0, 12)}`, prefix: "c261455", digest: w.digest, incident: "261455.r1.v1",
    tlp: "CLEAR", retrieved: "2026-12-18", indicators: 209, shared: 4 });
});

test("intel table: wp-r18-v1 is its own inverse, maps one code point to one, and leaves no listed address in the file", () => {
  assert.equal(r18("c261455:87"), "23:009617p");
  assert.equal(r18("203.0.113.9"), "4~866~5~857");
  for (const s of ["", "a", "Hello, World. ~ 0123456789", "2001:db8::1", "x\u00e9\u4e2d\u{1f600}y"]) {
    assert.equal(r18(r18(s)), s);
    assert.equal([...r18(s)].length, [...s].length);
  }
  const raw = readFileSync(JSON_PATH, "utf8");
  const v4 = (s) => [...s.matchAll(IPV4)].map((m) => m[1]);
  assert.deepEqual(v4("to 203.0.113.9. Then 198.51.100.7... (192.0.2.1), 10.0.0.1:443 and 10.0.0.2/8"),
    ["203.0.113.9", "198.51.100.7", "192.0.2.1", "10.0.0.1", "10.0.0.2"], "an address that ends a sentence counts");
  assert.deepEqual(v4("1.2.3.4.5 v1.2.3.4 1.2.3.45x 1.2.3.4.a"), [], "version-like numbers do not");
  assert.deepEqual(v4(raw), [], "no dotted IPv4 literal in the encoded file");
  for (const [, value] of FIXTURE.pairs) assert.ok(!raw.includes(`"${value}"`), `${value} in plain text`);
  for (const r of egressRanges()) assert.ok(!raw.includes(r), `${r} in plain text`);
  assert.ok(!raw.includes("ARTEX") && !raw.includes("CISA"), "the rule's text is encoded too");
});

test("intel table: decodeTable refuses another encoding, a changed address and a changed digest", () => {
  assert.throws(() => decodeTable({ ...wrapper(), encoding: "plain" }), /unknown intel table encoding "plain"/);
  assert.throws(() => decodeTable(null), /unknown intel table encoding/);
  const w = wrapper();
  w.table.indicators[0].value = r18("203.0.113.9");
  assert.throws(() => decodeTable(w), /does not hash to its digest/);
  const w2 = wrapper();
  w2.digest = "0".repeat(64);
  assert.throws(() => decodeTable(w2), /does not hash to its digest/);
  assert.doesNotThrow(() => decodeTable(wrapper()));
});

/** The module specifiers a source file names (import ... from, import "...", import(), export ... from, require()). */
const specifiers = (src) => [...src.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'`]([^"'`]+)["'`]/g)].map((m) => m[1]);

test("intel table: imported only by the engine host (src/worker/host.js); the generated JSON only by intel_table.js", () => {
  const importers = { table: [], json: [] };
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(m?js|jsx)$/.test(name)) {
        const specs = specifiers(readFileSync(p, "utf8"));
        const rel = relative(join(appRoot, "src"), p);
        if (specs.some((x) => /(^|\/)intel_table(\.js)?$/.test(x))) importers.table.push(rel);
        // a generated table (generated/intel_c<n>.json): a named import of it carries the encoded table without its digest
        if (specs.some((x) => /(^|\/)intel_c\d+(\.json)?$/.test(x))) importers.json.push(rel);
      }
    }
  };
  walk(join(appRoot, "src"));
  assert.deepEqual(importers, { table: ["worker/host.js"], json: ["engine/intel_table.js"] });
  assert.deepEqual(specifiers('import { table as T } from "../engine/generated/intel_c261455.json";\nimport "./intel_table.js";\n'
    + 'export { r18 } from "../engine/intel_table.js"; const j = await import(\'./generated/intel_c261455.json\', { with: { type: "json" } });'),
  ["../engine/generated/intel_c261455.json", "./intel_table.js", "../engine/intel_table.js", "./generated/intel_c261455.json"]);
  assert.ok(!readFileSync(join(appRoot, "src/engine/index.js"), "utf8").includes("intel_table"));
  assert.ok(!readFileSync(join(appRoot, "src/engine/index.js"), "utf8").includes("intel_c261455"));
});

test("intel table: esbuild's module graph puts the table into engine.host.mjs only, never into the page or the worker shell", async () => {
  // the three entry points of build.mjs, resolved as esbuild resolves them (also through imports of imports)
  const graph = async (entry, extra = {}) => {
    const r = await esbuild.build({ entryPoints: [join(appRoot, entry)], bundle: true, write: false, metafile: true, logLevel: "silent",
      absWorkingDir: appRoot, outfile: join(appRoot, "out.js"), jsx: "automatic", jsxImportSource: "preact", loader: { ".css": "text" }, ...extra });
    return Object.keys(r.metafile.inputs);
  };
  const TABLE = /(^|\/)src\/engine\/(generated\/intel_c\d+\.json|intel_table\.js)$/;
  const host = await graph("src/worker/host_entry.js", { format: "esm" });
  assert.deepEqual(host.filter((p) => TABLE.test(p)).sort(), ["src/engine/generated/intel_c261455.json", "src/engine/intel_table.js"]);
  const page = await graph("src/ui/main.jsx", { format: "iife" });
  assert.ok(page.includes("src/ui/app.jsx") && page.length > 30, "the page graph was read");
  assert.deepEqual(page.filter((p) => TABLE.test(p)), [], "the page bundle carries no table");
  const shell = await graph("src/worker/entry.js", { format: "esm", external: ["fortiprint-host"] });
  assert.deepEqual(shell.filter((p) => TABLE.test(p)), [], "the worker shell carries no table");
});

test("intel table: the engine's status names the table it carries", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "intel-table-status" });
  const st = await host.call("status");
  assert.deepEqual(st.intelTable, builtinTableInfo());
  assert.equal(st.intelTable.tag, builtinTag());
});
