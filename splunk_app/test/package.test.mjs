import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, mkdirSync, copyFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { gunzipSync, gzipSync } from "node:zlib";
import { egressRanges } from "../src/engine/intel_table.js";

const root = new URL("..", import.meta.url).pathname;
// package.mjs refuses a fortiprint/ with uncommitted changes unless SOURCE_DATE_EPOCH is set (a checkout being worked on):
// the tests give it a fixed time (0.3.0's package time), except the one about the git time
const DATE = "1797627981";
const run = (args) => execFileSync(process.execPath, args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  env: { ...process.env, SOURCE_DATE_EPOCH: DATE } });

test("package.mjs is reproducible and its .spl passes the heuristic package checks", (t) => {
  const a = mkdtempSync(join(tmpdir(), "spl-a-")), b = mkdtempSync(join(tmpdir(), "spl-b-"));
  t.after(() => { for (const d of [a, b]) rmSync(d, { recursive: true, force: true }); });
  run(["package.mjs", "--out", a]);
  run(["package.mjs", "--out", b]);
  const [name] = readdirSync(a).filter((f) => f.endsWith(".spl"));
  assert.match(name, /^fortiprint-\d+\.\d+\.\d+\.spl$/);
  assert.ok(readFileSync(join(a, name)).equals(readFileSync(join(b, name))), "two runs give the same bytes");
  const sha = readFileSync(join(a, `${name}.sha256`), "utf8");
  assert.match(sha, new RegExp(`^[0-9a-f]{64}  ${name.replace(/\./g, "\\.")}\\n$`));
  const out = run(["tools/check_package.mjs", join(a, name)]); // exits 1 on any FAIL
  assert.match(out, / 0 warnings, 0 failed /, "no check warns either (0.3.0's package passed them all)");
});

test("package.mjs dates the package by the last commit that touched fortiprint/, and refuses uncommitted files without SOURCE_DATE_EPOCH", (t) => {
  // a stand-in git first on PATH: "git log" gives a commit time, "git status" the changes each case names
  const d = mkdtempSync(join(tmpdir(), "spl-git-"));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  mkdirSync(join(d, "bin"));
  const pkg = (status, epoch = null) => {
    writeFileSync(join(d, "bin", "git"), `#!/bin/sh\ncase "$1" in\n  log) echo 1797000000 ;;\n  status) printf '%s' '${status}' ;;\nesac\n`, { mode: 0o755 });
    const out = join(d, `out-${status ? "dirty" : "clean"}-${epoch ?? "git"}`);
    const env = { ...process.env, PATH: `${join(d, "bin")}:${process.env.PATH}` };
    delete env.SOURCE_DATE_EPOCH;
    if (epoch) env.SOURCE_DATE_EPOCH = epoch;
    const r = spawnSync(process.execPath, ["package.mjs", "--out", out], { cwd: root, encoding: "utf8", env });
    let files = [];
    try { files = readdirSync(out); } catch { /* not written */ }
    const spl = files.find((f) => f.endsWith(".spl"));
    // the time in the archive's first header (every entry has the same one)
    const mtime = spl ? parseInt(gunzipSync(readFileSync(join(out, spl))).subarray(136, 148).toString("latin1"), 8) : null;
    return { code: r.status, stdout: r.stdout, stderr: r.stderr, mtime, files };
  };
  // committed: dated by the last commit that touched fortiprint/, and the output says which time it used
  const clean = pkg("");
  assert.equal(clean.code, 0, clean.stderr);
  assert.equal(clean.mtime, 1797000000);
  assert.ok(clean.stdout.includes("dated 2026-12-11T14:40:00.000Z (SOURCE_DATE_EPOCH=1797000000, the last commit that touched fortiprint/)"), clean.stdout);
  // uncommitted changes: refused (committing them would change the time, so the bytes), and nothing is written
  const dirty = pkg(" M fortiprint/README.md");
  assert.equal(dirty.code, 1);
  assert.ok(dirty.stderr.startsWith("package: fortiprint/ has uncommitted changes: commit them first"), dirty.stderr);
  assert.ok(dirty.stderr.includes("M fortiprint/README.md"), dirty.stderr);
  assert.deepEqual(dirty.files, []);
  // ... unless the time is given: a test package, with a warning
  const given = pkg(" M fortiprint/README.md", DATE);
  assert.equal(given.code, 0, given.stderr);
  assert.equal(given.mtime, Number(DATE));
  assert.ok(given.stderr.includes(`warning: fortiprint/ has uncommitted changes; the package is dated by SOURCE_DATE_EPOCH=${DATE}`), given.stderr);
  assert.ok(given.stdout.includes(`(SOURCE_DATE_EPOCH=${DATE})`), given.stdout);
});

test("the built page files are ASCII: Splunk Web serves them without a charset", () => {
  // esbuild's charset "ascii" does not escape a regular expression's characters (the Settings form's "∞" did that once)
  for (const f of ["fortiprint.js", "engine.host.mjs", "engine.worker.mjs"]) {
    const bytes = readFileSync(join(root, "fortiprint/appserver/static/pages", f));
    const i = bytes.findIndex((b) => b > 0x7f);
    assert.equal(i, -1, `${f}: a non-ASCII byte at ${i}: ${JSON.stringify(bytes.subarray(Math.max(0, i - 40), i + 40).toString("utf8"))}`);
  }
});

test("npm run check with no path checks the package of app.conf's version, not the file name that sorts last", (t) => {
  // a copy of the checker, app.conf and a dist/ with other versions' packages: 0.9.0 and 0.10.0 sort after this version
  const d = mkdtempSync(join(tmpdir(), "spl-pick-"));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  for (const sub of ["tools", "fortiprint/default", "dist"]) mkdirSync(join(d, sub), { recursive: true });
  copyFileSync(join(root, "tools/check_package.mjs"), join(d, "tools/check_package.mjs"));
  copyFileSync(join(root, "fortiprint/default/app.conf"), join(d, "fortiprint/default/app.conf"));
  const version = readFileSync(join(root, "fortiprint/default/app.conf"), "utf8").match(/^\[id\][^[]*?^version\s*=\s*(\S+)/m)[1];
  for (const v of ["0.9.0", "0.10.0", "9.0.0"]) writeFileSync(join(d, "dist", `fortiprint-${v}.spl`), "not a package");
  const check = () => {
    try { return { code: 0, out: execFileSync(process.execPath, ["tools/check_package.mjs"], { cwd: d, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }) }; }
    catch (e) { return { code: e.status, out: `${e.stdout}${e.stderr}` }; }
  };
  // the current version's package is missing: an error, not a check of another version's
  assert.deepEqual(check(), { code: 1, out: `no package for version ${version} in dist/ (fortiprint-${version}.spl); run npm run package\n` });
  run(["package.mjs", "--out", join(d, "dist")]);
  const ok = check();
  assert.equal(ok.code, 0, ok.out);
  assert.ok(ok.out.includes(`archive is gzip-compressed`) && ok.out.includes(`fortiprint-${version}.spl`), ok.out);
  assert.ok(!/fortiprint-(0\.9\.0|0\.10\.0|9\.0\.0)\.spl/.test(ok.out), ok.out);
});

// ---- third-party data (the built-in indicator table, CISA rule 261455) and the checks that guard it

const PAGES = join(root, "fortiprint/appserver/static/pages");
const TABLE_DIGEST = JSON.parse(readFileSync(join(root, "src/engine/generated/intel_c261455.json"), "utf8")).digest;

test("the indicator table is bundled into engine.host.mjs only, and the notices credit CISA without a public-domain claim", () => {
  const has = (f) => readFileSync(join(PAGES, f), "latin1").replace(/\\\r?\n/g, "").includes(TABLE_DIGEST);
  assert.ok(has("engine.host.mjs"), "engine.host.mjs carries the table (src/worker/host.js imports it)");
  assert.ok(!has("fortiprint.js"), "the page bundle does not carry it");
  assert.ok(!has("engine.worker.mjs"), "the worker shell does not carry it");
  const notices = readFileSync(join(root, "fortiprint/THIRD-PARTY-NOTICES.txt"), "utf8");
  assert.match(notices, /^FortiPrint \S+ bundles the following third-party packages \(from npm\) and data\.\n/);
  const credit = readFileSync(join(root, "licenses/cisa-261455.txt"), "utf8").trim();
  assert.ok(notices.includes(`Third-party data: cisa-261455\n${"-".repeat(78)}\n${credit}\n`), "the data section is the licence file's text");
  assert.ok(notices.indexOf("Third-party data: cisa-261455") > notices.lastIndexOf("\numap-js "), "the data follows the packages");
  for (const s of ["CISA", "TLP:CLEAR", "261455.r1.v1", "96969c4fa87c60628847d2c47c1352b588de9ca61674187b0eff39a9bf7a0767", "Retrieved: 2026-12-18",
    "Indicators compiled by CISA from the sources the rule cites (the reference list is kept in the repository\ncopy of the rule). TLP:CLEAR permits disclosure. Used unmodified, with attribution. No endorsement by CISA.",
    "never contacted", "209 IP indicators"]) assert.ok(credit.includes(s), s);
  const notice = readFileSync(join(root, "../NOTICE"), "utf8");
  assert.ok(notice.includes("Indicators compiled by CISA from the sources the rule cites") && notice.includes("No\n  endorsement by CISA."));
  for (const [name, text] of [["THIRD-PARTY-NOTICES.txt", notices], ["cisa-261455.txt", credit], ["NOTICE", notice]]) {
    assert.ok(!/public[- ]domain|17 U\.S\.C/i.test(text), `${name} makes no public-domain claim`);
  }
});

/** The entries of a .spl (regular files and folders), as check_package.mjs reads them. */
function splEntries(file) {
  const tar = gunzipSync(readFileSync(file));
  const out = [];
  for (let off = 0; off + 512 <= tar.length;) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const str = (a, l) => h.subarray(a, a + l).toString("latin1").replace(/\0.*$/s, "");
    const size = parseInt(str(124, 12), 8) || 0, pre = str(345, 155);
    out.push({ path: pre ? `${pre}/${str(0, 100)}` : str(0, 100), dir: str(156, 1) === "5", data: Buffer.from(tar.subarray(off + 512, off + 512 + size)) });
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}
/** A .spl of the entries (ustar, gzip): enough for check_package.mjs. */
function writeSpl(file, entries) {
  const parts = [];
  for (const e of entries) {
    const h = Buffer.alloc(512);
    assert.ok(e.path.length <= 100, e.path);
    const put = (off, s) => h.write(s, off, "latin1");
    const oct = (off, len, n) => put(off, n.toString(8).padStart(len - 1, "0") + "\0");
    put(0, e.path); oct(100, 8, e.dir ? 0o755 : 0o644); oct(108, 8, 0); oct(116, 8, 0);
    oct(124, 12, e.dir ? 0 : e.data.length); oct(136, 12, Number(DATE)); h.fill(0x20, 148, 156); put(156, e.dir ? "5" : "0");
    put(257, "ustar\0"); put(263, "00");
    let sum = 0; for (const b of h) sum += b;
    put(148, sum.toString(8).padStart(6, "0") + "\0 ");
    parts.push(h);
    if (!e.dir) { parts.push(e.data); const pad = (512 - (e.data.length % 512)) % 512; if (pad) parts.push(Buffer.alloc(pad)); }
  }
  parts.push(Buffer.alloc(1024));
  writeFileSync(file, gzipSync(Buffer.concat(parts)));
}

test("check_package FAILs a lookups/ folder, a public IPv4 literal, a listed address in plain text, notices without the CISA credit, and the table outside engine.host.mjs", (t) => {
  const d = mkdtempSync(join(tmpdir(), "spl-data-"));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  run(["package.mjs", "--out", d]);
  const [name] = readdirSync(d).filter((f) => f.endsWith(".spl"));
  const base = splEntries(join(d, name));
  const check = (label, change) => {
    const entries = change(base.map((e) => ({ ...e, data: Buffer.from(e.data) })));
    const file = join(d, `${label}.spl`);
    writeSpl(file, entries);
    const r = spawnSync(process.execPath, ["tools/check_package.mjs", file], { cwd: root, encoding: "utf8" });
    return { code: r.status, out: r.stdout, fails: r.stdout.split("\n").filter((l) => l.startsWith("FAIL")).map((l) => l.slice(6).trim()) };
  };
  const edit = (path, f) => (entries) => entries.map((e) => (e.path === `fortiprint/${path}` ? { ...e, data: Buffer.from(f(e.data.toString("latin1")), "latin1") } : e));
  const failsWith = (r, start) => r.fails.some((l) => l.startsWith(start));
  // the package as built passes (the rebuilt archive changes nothing the checks read)
  const same = check("same", (e) => e);
  assert.equal(same.code, 0, same.out);
  // a test lookup left in the app directory
  const lookup = check("lookup", (e) => [...e, { path: "fortiprint/lookups/", dir: true, data: Buffer.alloc(0) },
    { path: "fortiprint/lookups/intel_test.csv", dir: false, data: Buffer.from("ip,threat_key\n203.0.113.9,test\n") }]);
  assert.equal(lookup.code, 1);
  assert.deepEqual(lookup.fails.map((l) => l.split("  ")[0]), ["no lookups/ folder (the app ships no lookup; a test CSV must never ship)"]);
  // a public address pasted into the README fails, also at the end of a sentence; documentation, private and reserved
  // ranges do not, and neither do version-like numbers
  const PUBLIC = "no public IPv4 literal in any packaged file", PLAIN = "no listed address or egress range of an indicator table in plain text";
  const failLine = (r, start) => r.fails.find((l) => l.startsWith(start)) ?? "";
  const pub = check("public", edit("README.md", (s) => `${s}\nSeen from 100.128.0.1 and 203.0.113.9.\n`));
  assert.equal(pub.code, 1);
  assert.ok(failLine(pub, PUBLIC).endsWith("  1: 100.128.0.1 (README.md)"), pub.out);
  const sentence = check("sentence", edit("README.md", (s) => `${s}\nThe beacon went to 100.128.0.2.\nThen to 100.128.0.3...\nAnd 100.128.0.4.`));
  assert.deepEqual(sentence.fails.map((l) => l.split("  ")[0]), [`${PUBLIC} (documentation, private and reserved ranges only)`]);
  assert.ok(failLine(sentence, PUBLIC).endsWith("  3: 100.128.0.2 (README.md), 100.128.0.3 (README.md), 100.128.0.4 (README.md)"), sentence.out);
  const allowed = (r) => Number((r.out.match(/^PASS +no public IPv4 literal .*?  (\d+) documentation, private or reserved$/m) ?? [])[1]);
  assert.ok(allowed(same) > 0, same.out);
  const doc = check("doc", edit("README.md", (s) => `${s}\nExamples: 203.0.113.9, 198.51.100.7, 192.0.2.1, 10.1.2.3, 100.64.0.1, 255.255.255.255 and 192.0.2.44.
Not addresses: 1.2.3.4.5, v8.8.8.8, 8.8.8.8.8 and 1.1.1.1a.\n`));
  assert.equal(doc.code, 0, doc.out);
  assert.equal(allowed(doc), allowed(same) + 7, "each of the seven examples is read (the last one ends the sentence) and allowed");
  // the table written in plain text (a decoded copy in the host bundle) fails the same check, and the listed-address check
  const listed = JSON.parse(readFileSync(join(root, "../tests/fixtures/intel/c261455_ids.json"), "utf8")).pairs.map((p) => p[1]);
  const plain = check("plain", edit("appserver/static/pages/engine.host.mjs", (s) => `${s}\nconst LISTED=${JSON.stringify(listed)};\n`));
  assert.ok(failLine(plain, PUBLIC).includes("  207: "), plain.out);
  assert.ok(failLine(plain, PLAIN).includes("  209: "), plain.out);
  // a listed IPv6 address (in either letter case) or an egress range pasted into the README: only the listed-address check sees it
  const v6 = listed.filter((v) => v.includes(":"));
  assert.equal(v6.length, 2);
  const range = egressRanges().find((r) => r.includes(":"));
  const six = check("six", edit("README.md", (s) => `${s}\nSeen: ${v6[0]}, [${v6[1].toUpperCase()}]:443 and ${range}.\nNot listed: ${v6[0]}:1 and ${range.split("/")[0]}1.\n`));
  assert.deepEqual(six.fails.map((l) => l.split("  ")[0]), [`${PLAIN} (IPv4 and IPv6)`]);
  assert.ok(failLine(six, PLAIN).endsWith(`  3: ${v6[0]} (README.md), ${v6[1]} (README.md), ${range.split("/")[0]} (README.md)`), six.out);
  // notices without the data section, and without notices at all
  const uncredited = check("uncredited", edit("THIRD-PARTY-NOTICES.txt", (s) => s.slice(0, s.indexOf("=".repeat(78) + "\nThird-party data: cisa-261455"))));
  assert.deepEqual(uncredited.fails.map((l) => l.split("  ")[0]), ["THIRD-PARTY-NOTICES.txt credits CISA for every indicator table (\"Third-party data: cisa-<n>\")"]);
  const noNotices = check("nonotices", (e) => e.filter((x) => x.path !== "fortiprint/THIRD-PARTY-NOTICES.txt"));
  assert.ok(failsWith(noNotices, "third-party notices are included"), noNotices.out);
  // the table in the page bundle (its digest there), and a host bundle without it
  const inPage = check("inpage", edit("appserver/static/pages/fortiprint.js", (s) => `${s}\nvar T="${TABLE_DIGEST}";\n`));
  assert.ok(inPage.fails.some((l) => l.startsWith("each indicator table is bundled into engine.host.mjs only")
    && l.includes("intel_c261455.json: its digest is also in appserver/static/pages/fortiprint.js")), inPage.out);
  const notInHost = check("nothost", edit("appserver/static/pages/engine.host.mjs", (s) => s.split(TABLE_DIGEST).join("0".repeat(64))));
  assert.ok(notInHost.fails.some((l) => l.includes("intel_c261455.json: its digest is not in engine.host.mjs")), notInHost.out);
  // the encoded table in the page bundle without its digest (a UI module that imports the generated JSON itself: esbuild drops
  // the unused digest), and a host bundle that lost part of the table
  const w = JSON.parse(readFileSync(join(root, "src/engine/generated/intel_c261455.json"), "utf8"));
  const encoded = 2 * w.table.indicators.length + w.table.egress.length;
  const json = check("json", edit("appserver/static/pages/fortiprint.js", (s) => `${s}\nvar T=${JSON.stringify(w.table)};\n`));
  assert.ok(!JSON.stringify(w.table).includes(TABLE_DIGEST) && !json.out.includes("its digest is also in"), json.out);
  assert.deepEqual(json.fails.map((l) => l.split("  ")[0]), ["each indicator table is bundled into engine.host.mjs only (its digest and encoded indicators are in no other file)"]);
  assert.ok(json.fails[0].endsWith(`intel_c261455.json: ${encoded} of its ${encoded} encoded ids, addresses and ranges are also in appserver/static/pages/fortiprint.js`), json.out);
  const first = w.table.indicators[0].id;
  const partial = check("partial", edit("appserver/static/pages/engine.host.mjs", (s) => s.split(`"${first}"`).join('"x"')));
  assert.ok(partial.fails.some((l) => l.endsWith(`intel_c261455.json: 1 of its ${encoded} encoded ids, addresses and ranges are not in engine.host.mjs`)), partial.out);
});
