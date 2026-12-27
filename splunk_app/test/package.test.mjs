import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, mkdirSync, copyFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { gunzipSync } from "node:zlib";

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
