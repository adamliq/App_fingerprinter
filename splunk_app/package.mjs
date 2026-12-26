#!/usr/bin/env node
// Packages the Splunk app as dist/fortiprint-<version>.spl: a gzipped tar with one
// top-level folder named after the app id, the format that Apps > Install app from
// file and Splunkbase accept.
//
//   node package.mjs [--out <dir>]      (npm run package builds the bundles first)
//
// The package is reproducible: entries are sorted, owned by 0:0, mode 755 (folders)
// or 644 (files), and stamped with one fixed time (SOURCE_DATE_EPOCH, else the time
// of the last commit that touched fortiprint/). The same files and time give the same
// bytes. Without SOURCE_DATE_EPOCH it refuses a fortiprint/ with uncommitted changes:
// committing them changes that time, and so the bytes. It prints the time it used.
// It leaves out what must never ship: local/, metadata/local.meta, hidden files and
// editor or OS litter. It refuses symbolic links and executable files, and reads the
// finished archive back to check it.
import { readFileSync, writeFileSync, readdirSync, lstatSync, mkdirSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import { parseArgs } from "node:util";

const here = dirname(fileURLToPath(import.meta.url));
const APP = "fortiprint";
const appDir = join(here, APP);
const { values: o } = parseArgs({ options: { out: { type: "string", default: join(here, "dist") } } });

// ---- app.conf: the id must match the folder, and both version keys must agree
const conf = readFileSync(join(appDir, "default", "app.conf"), "utf8");
const stanzas = {};
let cur = null;
for (const line of conf.split(/\r?\n/)) {
  const s = line.match(/^\s*\[([^\]]*)\]\s*$/);
  if (s) { cur = stanzas[s[1]] ??= {}; continue; }
  const kv = line.match(/^\s*([^#=\s][^=]*?)\s*=\s*(.*?)\s*$/);
  if (kv && cur) cur[kv[1]] = kv[2];
}
const version = stanzas.id?.version;
const fail = (msg) => { console.error(`package: ${msg}`); process.exit(1); };
if (stanzas.package?.id !== APP) fail(`app.conf [package] id is ${stanzas.package?.id}, expected ${APP}`);
if (stanzas.id?.name !== APP) fail(`app.conf [id] name is ${stanzas.id?.name}, expected ${APP}`);
if (!/^\d+\.\d+\.\d+$/.test(version ?? "")) fail(`app.conf [id] version "${version}" is not MAJOR.MINOR.PATCH`);
if (stanzas.launcher?.version !== version) fail(`app.conf [launcher] version ${stanzas.launcher?.version} differs from [id] version ${version}`);
// [install] build keys Splunk Web's static-file cache; tie it to the version so every release changes it
const [maj, min, pat] = version.split(".").map(Number);
const build = String(maj * 10000 + min * 100 + pat);
if (stanzas.install?.build !== build) fail(`app.conf [install] build is ${stanzas.install?.build}; for version ${version} it must be ${build} (major * 10000 + minor * 100 + patch)`);

// ---- collect the files
const SKIP_NAME = /^\.|~$|\.(swp|swo|pyc|pyo|orig|rej|bak|tmp)$|^(__pycache__|Thumbs\.db|desktop\.ini|__MACOSX)$/i;
const entries = []; // { path, dir, data }
function walk(abs) {
  const rel = relative(appDir, abs).split("\\").join("/");
  for (const name of readdirSync(abs).sort()) {
    const p = join(abs, name), r = rel ? `${rel}/${name}` : name;
    if (SKIP_NAME.test(name) || r === "local" || r === "metadata/local.meta") { console.error(`  skipped ${APP}/${r}`); continue; }
    const st = lstatSync(p);
    if (st.isSymbolicLink()) fail(`${APP}/${r} is a symbolic link`);
    if (st.isDirectory()) { entries.push({ path: `${APP}/${r}/`, dir: true }); walk(p); }
    else if (st.isFile()) {
      if (st.mode & 0o111) fail(`${APP}/${r} is executable; the app ships no scripts`);
      entries.push({ path: `${APP}/${r}`, dir: false, data: readFileSync(p) });
    } else fail(`${APP}/${r} is not a regular file or folder`);
  }
}
entries.push({ path: `${APP}/`, dir: true });
walk(appDir);
for (const need of ["default/app.conf", "metadata/default.meta", "README.md", "appserver/static/pages/fortiprint.js",
  "appserver/static/pages/engine.host.mjs", "appserver/static/pages/engine.worker.mjs", "THIRD-PARTY-NOTICES.txt"]) {
  if (!entries.some((e) => e.path === `${APP}/${need}`)) fail(`${APP}/${need} is missing (run npm run build?)`);
}

// ---- one fixed time for every entry
let mtime = Number(process.env.SOURCE_DATE_EPOCH);
const given = Number.isInteger(mtime) && mtime > 0;
if (!given) {
  try { mtime = Number(execFileSync("git", ["log", "-1", "--format=%ct", "--", APP], { cwd: here, encoding: "utf8" }).trim()); } catch { mtime = NaN; }
}
if (!Number.isInteger(mtime) || mtime <= 0) fail("no SOURCE_DATE_EPOCH and no git history to date the package");
let dirty = "";
try { dirty = execFileSync("git", ["status", "--porcelain", "--", APP], { cwd: here, encoding: "utf8" }).trim(); } catch { /* not a git checkout */ }
// dated by the last commit, a package of uncommitted files could not be made again once they are committed
if (dirty && !given) {
  fail(`${APP}/ has uncommitted changes: commit them first (the package is dated by the last commit that touched ${APP}/, so `
    + `committing them would change its bytes), or set SOURCE_DATE_EPOCH for a test package:\n${dirty}`);
}
if (dirty) console.error(`warning: ${APP}/ has uncommitted changes; the package is dated by SOURCE_DATE_EPOCH=${mtime}:\n${dirty}`);

// ---- ustar
const enc = new TextEncoder();
function header({ path, dir, data }) {
  const h = Buffer.alloc(512);
  let name = path, prefix = "";
  if (/[^\x20-\x7e]/.test(path)) fail(`non-ASCII path: ${path}`);
  if (name.length > 100) { // split at a "/" into prefix (up to 155) and name (up to 100)
    let i = path.indexOf("/");
    while (i !== -1 && !(i <= 155 && path.length - i - 1 <= 100 && i < path.length - 1)) i = path.indexOf("/", i + 1);
    if (i === -1) fail(`path too long for ustar: ${path}`);
    prefix = path.slice(0, i); name = path.slice(i + 1);
  }
  const put = (off, len, s) => { const b = enc.encode(s); if (b.length > len) fail(`field overflow in ${path}`); h.set(b, off); };
  const oct = (off, len, n) => put(off, len, n.toString(8).padStart(len - 1, "0") + "\0");
  put(0, 100, name);
  oct(100, 8, dir ? 0o755 : 0o644);
  oct(108, 8, 0); oct(116, 8, 0);
  oct(124, 12, dir ? 0 : data.length);
  oct(136, 12, mtime);
  h.fill(0x20, 148, 156); // checksum counted as spaces
  put(156, 1, dir ? "5" : "0");
  put(257, 6, "ustar\0"); put(263, 2, "00");
  put(265, 32, "root"); put(297, 32, "root");
  oct(329, 8, 0); oct(337, 8, 0);
  put(345, 155, prefix);
  let sum = 0; for (const b of h) sum += b;
  put(148, 8, sum.toString(8).padStart(6, "0") + "\0 ");
  return h;
}
const parts = [];
for (const e of entries) {
  parts.push(header(e));
  if (!e.dir) { parts.push(e.data); const pad = (512 - (e.data.length % 512)) % 512; if (pad) parts.push(Buffer.alloc(pad)); }
}
parts.push(Buffer.alloc(1024)); // end-of-archive
let tar = Buffer.concat(parts);
const RECORD = 10240; // pad to a whole tar record, as GNU tar and Python tarfile do
if (tar.length % RECORD) tar = Buffer.concat([tar, Buffer.alloc(RECORD - (tar.length % RECORD))]);
const spl = gzipSync(tar, { level: 9 });

// ---- read it back
const back = gunzipSync(spl);
const seen = [];
for (let off = 0; off + 512 <= back.length;) {
  const h = back.subarray(off, off + 512);
  if (h.every((b) => b === 0)) break;
  const str = (a, l) => h.subarray(a, a + l).toString("latin1").replace(/\0.*$/s, "");
  const size = parseInt(str(124, 12), 8);
  let sum = 0; for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i];
  if (sum !== parseInt(str(148, 8), 8)) fail(`bad checksum reading back ${str(0, 100)}`);
  const pre = str(345, 155), path = pre ? `${pre}/${str(0, 100)}` : str(0, 100);
  if (!path.startsWith(`${APP}/`)) fail(`entry outside ${APP}/: ${path}`);
  const e = entries[seen.length];
  if (path !== e.path) fail(`read back ${path}, wrote ${e.path}`);
  if (!e.dir && !back.subarray(off + 512, off + 512 + size).equals(e.data)) fail(`content of ${path} differs on read-back`);
  seen.push(path);
  off += 512 + Math.ceil(size / 512) * 512;
}
if (seen.length !== entries.length) fail(`read back ${seen.length} entries, wrote ${entries.length}`);

mkdirSync(o.out, { recursive: true });
const file = join(o.out, `${APP}-${version}.spl`);
writeFileSync(file, spl);
const sha = createHash("sha256").update(spl).digest("hex");
writeFileSync(`${file}.sha256`, `${sha}  ${APP}-${version}.spl\n`);
const files = entries.filter((e) => !e.dir);
console.log(`${relative(process.cwd(), file) || file}: ${files.length} files, ${(tar.length / 1024).toFixed(0)} KiB unpacked, `
  + `${(spl.length / 1024).toFixed(0)} KiB packed, dated ${new Date(mtime * 1000).toISOString()} (SOURCE_DATE_EPOCH=${mtime}`
  + `${given ? "" : ", the last commit that touched fortiprint/"})\nsha256 ${sha}`);
