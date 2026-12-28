#!/usr/bin/env node
// Heuristic, AppInspect-style checks of a packaged .spl: the mechanical rules a
// Splunk AppInspect or Splunk Cloud review applies to an app's files. It is not
// AppInspect and does not replace it; run AppInspect before publishing.
//
//   node tools/check_package.mjs [dist/fortiprint-<version>.spl]   (npm run check)
//
// With no path it checks dist/fortiprint-<version>.spl for the version fortiprint/default/app.conf names
// (not the file name that sorts last: 0.9.0 sorts after 0.10.0), and exits 1 if that package is missing.
//
// Prints one line per check (PASS / WARN / FAIL) and exits 1 if any check fails.
import { readFileSync, existsSync, readdirSync } from "node:fs";
import { join, dirname, extname, basename } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";
import { execFileSync } from "node:child_process";

const here = dirname(dirname(fileURLToPath(import.meta.url)));
const APP = "fortiprint";
let file = process.argv[2];
if (!file) {
  // the package of the app's current version: app.conf's [id] version, as package.mjs names it
  let stanza = null, version = null;
  for (const line of readFileSync(join(here, APP, "default", "app.conf"), "utf8").split(/\r?\n/)) {
    const s = line.match(/^\s*\[([^\]]*)\]\s*$/);
    if (s) { stanza = s[1]; continue; }
    const kv = line.match(/^\s*version\s*=\s*(.*?)\s*$/);
    if (kv && stanza === "id") version = kv[1];
  }
  if (!version) { console.error(`no [id] version in ${APP}/default/app.conf`); process.exit(1); }
  file = join(here, "dist", `${APP}-${version}.spl`);
  if (!existsSync(file)) { console.error(`no package for version ${version} in dist/ (${APP}-${version}.spl); run npm run package`); process.exit(1); }
}

const results = [];
const report = (status, check, detail = "") => results.push({ status, check, detail });
const pass = (c, d) => report("PASS", c, d), warn = (c, d) => report("WARN", c, d), fail = (c, d) => report("FAIL", c, d);

// ---- read the archive
let tar;
try { tar = gunzipSync(readFileSync(file)); pass("archive is gzip-compressed", basename(file)); }
catch (e) { fail("archive is gzip-compressed", e.message); finish(); }
const entries = [];
for (let off = 0; off + 512 <= tar.length;) {
  const h = tar.subarray(off, off + 512);
  if (h.every((b) => b === 0)) break;
  const str = (a, l) => h.subarray(a, a + l).toString("utf8").replace(/\0.*$/s, "");
  const size = parseInt(str(124, 12), 8) || 0, pre = str(345, 155);
  const type = str(156, 1) || "0";
  let path = pre ? `${pre}/${str(0, 100)}` : str(0, 100);
  if (type === "x" || type === "g" || type === "L") { off += 512 + Math.ceil(size / 512) * 512; continue; } // pax / GNU long-name headers
  const mode = parseInt(str(100, 8), 8);
  entries.push({ path, type, mode, size, data: tar.subarray(off + 512, off + 512 + size) });
  off += 512 + Math.ceil(size / 512) * 512;
}
const files = entries.filter((e) => e.type === "0" || e.type === "\0");
const get = (p) => files.find((e) => e.path === `${APP}/${p}`);
const text = (p) => get(p)?.data.toString("utf8");

// ---- packaging
const roots = new Set(entries.map((e) => e.path.split("/")[0]));
roots.size === 1 && roots.has(APP) ? pass("one top-level folder named after the app id", APP) : fail("one top-level folder named after the app id", [...roots].join(", "));
const unsafe = entries.filter((e) => e.path.startsWith("/") || e.path.split("/").includes(".."));
unsafe.length ? fail("no absolute or parent-relative paths", unsafe.map((e) => e.path).join(", ")) : pass("no absolute or parent-relative paths");
const links = entries.filter((e) => !["0", "\0", "5"].includes(e.type));
links.length ? fail("only regular files and folders (no links or devices)", links.map((e) => `${e.path} (type ${e.type})`).join(", ")) : pass("only regular files and folders (no links or devices)");
const hidden = entries.filter((e) => e.path.split("/").some((s) => s.startsWith(".")) || /(^|\/)(__MACOSX|Thumbs\.db|desktop\.ini)(\/|$)/.test(e.path));
hidden.length ? fail("no hidden or OS litter files", hidden.map((e) => e.path).join(", ")) : pass("no hidden or OS litter files");
const local = entries.filter((e) => e.path.startsWith(`${APP}/local/`) || e.path === `${APP}/local/` || e.path === `${APP}/metadata/local.meta`);
local.length ? fail("no local/ folder or metadata/local.meta", local.map((e) => e.path).join(", ")) : pass("no local/ folder or metadata/local.meta");
const ww = entries.filter((e) => e.mode & 0o002), sx = entries.filter((e) => e.mode & 0o6000);
ww.length || sx.length ? fail("no world-writable or setuid/setgid entries", [...ww, ...sx].map((e) => e.path).join(", ")) : pass("no world-writable or setuid/setgid entries");
const execs = files.filter((e) => e.mode & 0o111);
execs.length ? warn("no executable files (the app has no scripts)", execs.map((e) => e.path).join(", ")) : pass("no executable files (the app has no scripts)");
const badName = entries.filter((e) => /[^A-Za-z0-9._\-/]/.test(e.path));
badName.length ? warn("file names use portable characters", badName.map((e) => e.path).join(", ")) : pass("file names use portable characters");
const PROHIBITED = /\.(exe|dll|so|dylib|bin|msi|com|bat|cmd|ps1|sh|py|pyc|pyo|jar|class|war|o|a|lib|pdb|whl|egg|zip|tar|tgz|gz|7z|rar)$/i;
const prohibited = files.filter((e) => PROHIBITED.test(e.path));
prohibited.length ? fail("no binaries, scripts or nested archives", prohibited.map((e) => e.path).join(", ")) : pass("no binaries, scripts or nested archives");
const ALLOWED_TOP = new Set(["default", "metadata", "appserver", "static", "README.md", "README.txt", "README", "LICENSE", "LICENSE.txt", "LICENSE.md", "THIRD-PARTY-NOTICES.txt", "app.manifest"]);
const odd = [...new Set(entries.map((e) => e.path.split("/")[1]).filter(Boolean))].filter((s) => !ALLOWED_TOP.has(s));
odd.length ? warn("only the expected top-level items (default, metadata, appserver, static, docs)", odd.join(", ")) : pass("only the expected top-level items (default, metadata, appserver, static, docs)");
// the app ships no lookup: a lookups/ folder is a test CSV left in the app directory (it would reach every install)
const lookups = entries.filter((e) => e.path.startsWith(`${APP}/lookups/`));
lookups.length ? fail("no lookups/ folder (the app ships no lookup; a test CSV must never ship)", lookups.map((e) => e.path).join(", "))
  : pass("no lookups/ folder (the app ships no lookup; a test CSV must never ship)");
const SERVER_SIDE = ["bin/", "lib/", "default/inputs.conf", "default/restmap.conf", "default/web.conf", "default/commands.conf", "default/server.conf",
  "default/indexes.conf", "default/authorize.conf", "default/limits.conf", "default/distsearch.conf", "default/outputs.conf", "default/passwords.conf"];
const server = files.filter((e) => SERVER_SIDE.some((s) => e.path.startsWith(`${APP}/${s}`)));
server.length ? warn("no server-side code or restricted .conf files", server.map((e) => e.path).join(", ")) : pass("no server-side code or restricted .conf files");
const total = files.reduce((a, e) => a + e.size, 0), biggest = files.reduce((a, e) => (e.size > a.size ? e : a), { size: 0 });
total < 50 * 2 ** 20 ? pass("unpacked size under 50 MB", `${(total / 2 ** 20).toFixed(2)} MB; largest ${biggest.path} ${(biggest.size / 2 ** 20).toFixed(2)} MB`)
  : warn("unpacked size under 50 MB", `${(total / 2 ** 20).toFixed(1)} MB`);

// ---- .conf files
function parseConf(src) {
  const st = {}; let cur = null; const errors = [];
  src.split(/\r?\n/).forEach((line, i) => {
    if (/^\s*(#|$)/.test(line)) return;
    const s = line.match(/^\s*\[([^\]]*)\]\s*$/);
    if (s) { cur = st[s[1]] ??= {}; return; }
    const kv = line.match(/^\s*([^=]+?)\s*=\s*(.*?)\s*$/);
    if (kv) { if (!cur) cur = st.default ??= {}; cur[kv[1]] = kv[2]; } else errors.push(`line ${i + 1}: ${line.trim()}`);
  });
  return { st, errors };
}
const confs = files.filter((e) => /\/(default)\/[^/]+\.conf$/.test(e.path) || e.path.endsWith(".meta"));
for (const c of confs) {
  const { errors } = parseConf(c.data.toString("utf8"));
  errors.length ? fail(`${c.path.slice(APP.length + 1)} parses as stanzas and key = value lines`, errors.join("; "))
    : pass(`${c.path.slice(APP.length + 1)} parses as stanzas and key = value lines`);
}
const appConf = text("default/app.conf");
if (!appConf) fail("default/app.conf exists"); else {
  const a = parseConf(appConf).st;
  const v = a.id?.version;
  a.package?.id === APP && a.id?.name === APP ? pass("app.conf [package] id and [id] name equal the folder name") : fail("app.conf [package] id and [id] name equal the folder name", `${a.package?.id} / ${a.id?.name}`);
  /^[a-z0-9_.-]+$/i.test(APP) && /^[A-Za-z]/.test(APP) ? pass("app id uses letters, digits, dot, dash, underscore and starts with a letter") : fail("app id characters");
  /^\d+\.\d+\.\d+$/.test(v ?? "") ? pass("app.conf [id] version is MAJOR.MINOR.PATCH", v) : fail("app.conf [id] version is MAJOR.MINOR.PATCH", String(v));
  a.launcher?.version === v ? pass("app.conf [launcher] version equals [id] version") : fail("app.conf [launcher] version equals [id] version", `${a.launcher?.version} vs ${v}`);
  /^\d+$/.test(a.install?.build ?? "") ? pass("app.conf [install] build is an integer", a.install.build) : warn("app.conf [install] build is an integer", String(a.install?.build));
  const [M, m, P] = String(v).split(".").map(Number), want = String(M * 10000 + m * 100 + P);
  a.install?.build === want ? pass("app.conf [install] build follows the version (changes every release)", want)
    : warn("app.conf [install] build follows the version (changes every release)", `${a.install?.build}, expected ${want}`);
  const truthy = (x) => /^(1|true|t|yes|y|on)$/i.test(String(x ?? "").trim());
  truthy(a.install?.is_configured) ? fail("app.conf does not mark setup as performed ([install] is_configured)", a.install.is_configured)
    : pass("app.conf does not mark setup as performed ([install] is_configured)");
  const desc = a.launcher?.description ?? "";
  desc.length <= 200 ? pass("app.conf [launcher] description is 200 characters or fewer", `${desc.length}`) : warn("app.conf [launcher] description is 200 characters or fewer", `${desc.length}`);
  a.launcher?.author && a.launcher?.description ? pass("app.conf [launcher] author and description are set") : fail("app.conf [launcher] author and description are set");
  const label = a.ui?.label ?? "";
  label.length >= 5 && label.length <= 80 ? pass("app.conf [ui] label is 5-80 characters", label) : warn("app.conf [ui] label is 5-80 characters", label);
  a.install?.state ? warn("app.conf does not set [install] state", a.install.state) : pass("app.conf does not set [install] state");
  const SPLUNK_CONFS = new Set(["alert_actions", "app", "audit", "authentication", "authorize", "checklist", "collections", "commands", "datamodels",
    "datatypesbnf", "distsearch", "eventtypes", "fields", "indexes", "inputs", "limits", "macros", "multikv", "outputs", "passwords", "props",
    "restmap", "savedsearches", "searchbnf", "segmenters", "server", "tags", "telemetry", "times", "transactiontypes", "transforms", "ui-prefs",
    "ui-tour", "user-prefs", "visualizations", "web", "workflow_actions"]);
  const builtinTriggers = Object.keys(a.triggers ?? {}).filter((k) => k.startsWith("reload.") && SPLUNK_CONFS.has(k.slice(7)));
  builtinTriggers.length ? fail("app.conf [triggers] has no reload entries for Splunk's own .conf files", builtinTriggers.join(", "))
    : pass("app.conf [triggers] has no reload entries for Splunk's own .conf files");
  const custom = confs.map((c) => basename(c.path, ".conf")).filter((n) => !["app", "default.meta"].includes(n) && !n.endsWith(".meta"));
  const STANDARD = new Set(["macros", "savedsearches", "eventtypes", "tags", "props", "transforms", "collections", "ui-prefs", "times", "workflow_actions", "datamodels", "web", "inputs", "indexes", "commands", "restmap", "server", "authorize", "limits", "alert_actions", "fields", "data/ui"]);
  const noTrigger = custom.filter((n) => !STANDARD.has(n) && !(a.triggers && `reload.${n}` in a.triggers));
  noTrigger.length ? warn("custom .conf files have [triggers] reload entries", noTrigger.join(", ")) : pass("custom .conf files have [triggers] reload entries", custom.join(", ") || "none");
}
const meta = text("metadata/default.meta");
if (!meta) fail("metadata/default.meta exists"); else {
  const m = parseConf(meta).st;
  const sys = Object.entries(m).filter(([, kv]) => kv.export === "system").map(([s]) => `[${s}]`);
  sys.length ? warn("default.meta exports nothing system-wide", sys.join(", ")) : pass("default.meta exports nothing system-wide");
  const openWrite = Object.entries(m).filter(([, kv]) => /write\s*:\s*\[\s*\*\s*\]/.test(kv.access ?? "")).map(([s]) => `[${s}]`);
  openWrite.length ? warn("default.meta does not give write access to every role", openWrite.join(", ")) : pass("default.meta does not give write access to every role");
}

// ---- XML
const xmls = files.filter((e) => e.path.endsWith(".xml"));
for (const x of xmls) {
  const rel = x.path.slice(APP.length + 1);
  try {
    execFileSync("python3", ["-I", "-c", "import sys, xml.etree.ElementTree as E; E.fromstring(sys.stdin.buffer.read())"], { input: x.data, stdio: ["pipe", "ignore", "pipe"] });
    pass(`${rel} is well-formed XML`);
  } catch (e) { fail(`${rel} is well-formed XML`, String(e.stderr || e.message).trim().split("\n").at(-1)); }
  const s = x.data.toString("utf8");
  if (/<dashboard|<form/.test(s)) {
    /<(dashboard|form)[^>]*\bversion="1\.1"/.test(s) ? pass(`${rel} is a version 1.1 Simple XML dashboard (jQuery 3.5)`) : fail(`${rel} is a version 1.1 Simple XML dashboard (jQuery 3.5)`);
    const scripts = [...s.matchAll(/\bscript="([^"]+)"/g)].flatMap((m) => m[1].split(",")).map((n) => n.trim().replace(/^[^:]+:/, ""));
    const missing = scripts.filter((n) => !get(`appserver/static/${n}`));
    missing.length ? fail(`${rel} scripts exist in appserver/static`, missing.join(", ")) : scripts.length && pass(`${rel} scripts exist in appserver/static`, scripts.join(", "));
  }
}
const nav = text("default/data/ui/nav/default.xml");
if (nav) {
  const views = new Set(files.filter((e) => /\/default\/data\/ui\/views\/[^/]+\.xml$/.test(e.path)).map((e) => basename(e.path, ".xml")));
  const BUILTIN = new Set(["search", "datasets", "reports", "alerts", "dashboards", "analytics_workspace"]);
  const refs = [...nav.matchAll(/<view\s+name="([^"]+)"/g)].map((m) => m[1]);
  const unknown = refs.filter((r) => !views.has(r) && !BUILTIN.has(r));
  unknown.length ? fail("nav refers only to views that exist", unknown.join(", ")) : pass("nav refers only to views that exist", refs.join(", "));
  /<view[^>]*default="true"/.test(nav) ? pass("nav has a default view") : warn("nav has a default view");
}

// ---- icons
const ICONS = { "static/appIcon.png": 36, "static/appIconAlt.png": 36, "static/appIcon_2x.png": 72, "static/appIconAlt_2x.png": 72 };
for (const [p, px] of Object.entries(ICONS)) {
  const f = get(p);
  if (!f) { warn(`${p} exists`); continue; }
  const d = f.data;
  const png = d.length > 24 && d.readUInt32BE(0) === 0x89504e47 && d.toString("latin1", 12, 16) === "IHDR";
  const w = png ? d.readUInt32BE(16) : 0, h = png ? d.readUInt32BE(20) : 0;
  png && w === px && h === px ? pass(`${p} is a ${px}x${px} PNG`) : fail(`${p} is a ${px}x${px} PNG`, png ? `${w}x${h}` : "not a PNG");
}

// ---- docs
const readme = files.find((e) => /^fortiprint\/README(\.md|\.txt)?$/.test(e.path));
readme && readme.size > 500 ? pass("README at the top of the app", `${readme.path.slice(APP.length + 1)}, ${readme.size} bytes`) : fail("README at the top of the app");
get("THIRD-PARTY-NOTICES.txt") ? pass("third-party notices are included") : fail("third-party notices are included");

// ---- third-party data: the compiled indicator tables (src/engine/generated/intel_c<n>.json next to this checker; written
// by python -m fortiprint.intel compile, decoded here with the engine's own src/engine/intel_table.js). Each must be credited
// in the notices and bundled into engine.host.mjs only: its digest (the sha256 of the plain table) and its encoded ids,
// addresses and egress ranges (wp-r18-v1, as the bundle holds them) appear in that file and in no other packaged file. The
// digest alone is not enough: a module that imports the generated JSON itself carries the table into its bundle without the
// digest (esbuild drops the properties nobody reads). And no packaged file holds a listed address or range in plain text.
const rel = (p) => p.slice(APP.length + 1);
// esbuild's lineLimit may split a long string literal with a backslash line continuation: join them before searching
const flat = (f) => f.data.toString("latin1").replace(/\\\r?\n/g, "");
const HOST_BUNDLE = `${APP}/appserver/static/pages/engine.host.mjs`;
const scanned = files.filter((f) => !/\.(png|jpe?g|gif|ico|woff2?|ttf|otf)$/i.test(f.path)).map((f) => {
  const s = flat(f);
  return { path: f.path, text: s, lower: s.toLowerCase() };
});
const gen = join(here, "src", "engine", "generated");
let tables = null;
if (existsSync(gen)) {
  let decodeTable = null, loadError = "";
  try { ({ decodeTable } = await import(pathToFileURL(join(here, "src", "engine", "intel_table.js")).href)); }
  catch (e) { loadError = `src/engine/intel_table.js does not load: ${e?.message || e}`; }
  tables = readdirSync(gen).filter((f) => /^intel_c\d+\.json$/.test(f)).sort().map((f) => {
    const t = { file: f, n: f.match(/^intel_c(\d+)\.json$/)[1], digest: "", encoded: [], plain: [], error: "" };
    try {
      const w = JSON.parse(readFileSync(join(gen, f), "utf8"));
      t.digest = String(w.digest ?? "");
      t.encoded = [...w.table.indicators.flatMap((i) => [i.id, i.value]), ...w.table.egress];
      if (!decodeTable) throw new Error(loadError);
      const d = decodeTable(w); // throws when the decoded table does not hash to the digest
      t.plain = [...d.indicators.map((i) => i.value), ...d.egress.map((r) => r.split("/")[0])];
    } catch (e) { t.error = String(e?.message || e); }
    return t;
  });
}
if (!tables) warn("indicator tables are credited, bundled into engine.host.mjs only, and not in plain text", "no src/engine/generated/ next to the checker: not checked");
else {
  const notices = text("THIRD-PARTY-NOTICES.txt") || "";
  const uncredited = tables.filter((t) => !notices.includes(`Third-party data: cisa-${t.n}`) || !notices.includes("CISA"));
  uncredited.length ? fail("THIRD-PARTY-NOTICES.txt credits CISA for every indicator table (\"Third-party data: cisa-<n>\")", uncredited.map((t) => t.file).join(", "))
    : pass("THIRD-PARTY-NOTICES.txt credits CISA for every indicator table (\"Third-party data: cisa-<n>\")", tables.map((t) => `cisa-${t.n}`).join(", ") || "no tables");
  const misplaced = [];
  const host = scanned.find((f) => f.path === HOST_BUNDLE)?.text ?? "";
  for (const t of tables) {
    if (!/^[0-9a-f]{64}$/.test(t.digest)) misplaced.push(`${t.file} has no digest`);
    else {
      const where = files.filter((e) => flat(e).includes(t.digest)).map((e) => e.path);
      if (!where.includes(HOST_BUNDLE)) misplaced.push(`${t.file}: its digest is not in engine.host.mjs`);
      const others = where.filter((p) => p !== HOST_BUNDLE);
      if (others.length) misplaced.push(`${t.file}: its digest is also in ${others.map(rel).join(", ")}`);
    }
    if (!t.encoded.length) { misplaced.push(`${t.file} has no encoded indicators${t.error ? `: ${t.error}` : ""}`); continue; }
    const missing = t.encoded.filter((m) => !host.includes(m)).length;
    if (missing) misplaced.push(`${t.file}: ${missing} of its ${t.encoded.length} encoded ids, addresses and ranges are not in engine.host.mjs`);
    for (const f of scanned) {
      const n = f.path === HOST_BUNDLE ? 0 : t.encoded.filter((m) => f.text.includes(m)).length;
      if (n) misplaced.push(`${t.file}: ${n} of its ${t.encoded.length} encoded ids, addresses and ranges are also in ${rel(f.path)}`);
    }
  }
  misplaced.length ? fail("each indicator table is bundled into engine.host.mjs only (its digest and encoded indicators are in no other file)", misplaced.join("; "))
    : pass("each indicator table is bundled into engine.host.mjs only (its digest and encoded indicators are in no other file)",
      tables.map((t) => `${t.file} ${t.digest.slice(0, 12)}, ${t.encoded.length} encoded values`).join(", ") || "no tables");
  // every listed address (IPv4 and IPv6, as the table spells them; IPv6 in any letter case) and every egress range's base
  // address, in any packaged file, engine.host.mjs included
  const plainHits = [];
  for (const t of tables) {
    if (t.error) { plainHits.push(`${t.file} does not decode: ${t.error}`); continue; }
    for (const f of scanned) for (const v of t.plain) if (hasAddress(f.lower, v)) plainHits.push(`${v} (${rel(f.path)})`);
  }
  plainHits.length ? fail("no listed address or egress range of an indicator table in plain text (IPv4 and IPv6)", `${plainHits.length}: ${plainHits.slice(0, 5).join(", ")}`)
    : pass("no listed address or egress range of an indicator table in plain text (IPv4 and IPv6)", tables.map((t) => `${t.file}: ${t.plain.length} addresses`).join(", ") || "no tables");
}
/**
 * Whether the text holds the address v (lower case) with no address character next to it: 1.2.3.4 is not found in
 * 11.2.3.4, 1.2.3.45 or 1.2.3.4.5, and is found in "1.2.3.4.", "1.2.3.4:443", "1.2.3.4/32" and "::ffff:1.2.3.4";
 * 2001:db8:: is found in "2001:db8::/32" and not in "2001:db8::1".
 */
function hasAddress(s, v) {
  const v6 = v.includes(":");
  for (let i = s.indexOf(v); i !== -1; i = s.indexOf(v, i + 1)) {
    const before = s.slice(Math.max(0, i - 1), i), after = s.slice(i + v.length, i + v.length + 2);
    if (!(v6 ? /[\w:]/.test(before) || /^(\w|:\w)/.test(after) : /[\w.]/.test(before) || /^(\w|\.\w)/.test(after))) return true;
  }
  return false;
}

// ---- IP literals: only documentation, private and reserved IPv4 ranges. A listed address in plain text (the indicator table
// is stored text-encoded, wp-r18-v1, which leaves no dotted address) or an address pasted into the docs fails, also at the
// end of a sentence ("... 8.8.8.8."): a "." after the four numbers belongs to them only when a letter, digit or "_" follows
// (1.2.3.4.5 and v1.2.3.4 are not addresses).
const ALLOWED_V4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
  "240.0.0.0/4", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
const IPV4 = /(?<![\w.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?!\w|\.\w)/g;
const v4num = (ip) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);
const inV4 = (ip, cidr) => { const [b, l] = cidr.split("/"), size = 2 ** (32 - Number(l)); return Math.floor(v4num(ip) / size) === Math.floor(v4num(b) / size); };
const publicIps = new Set();
let allowedIps = 0;
for (const f of scanned) {
  for (const m of f.text.matchAll(IPV4)) {
    if (ALLOWED_V4.some((c) => inV4(m[1], c))) allowedIps++;
    else publicIps.add(`${m[1]} (${rel(f.path)})`);
  }
}
publicIps.size ? fail("no public IPv4 literal in any packaged file (documentation, private and reserved ranges only)", `${publicIps.size}: ${[...publicIps].slice(0, 5).join(", ")}`)
  : pass("no public IPv4 literal in any packaged file (documentation, private and reserved ranges only)", `${allowedIps} documentation, private or reserved`);

// ---- JavaScript
const js = files.filter((e) => /\.(m?js)$/.test(e.path));
const scan = (re, label, level = warn, allow = () => false) => {
  const hits = [];
  for (const f of js) {
    const s = f.data.toString("utf8");
    for (const m of s.matchAll(re)) {
      const ctx = s.slice(Math.max(0, m.index - 40), m.index + m[0].length + 40).replace(/\s+/g, " ");
      if (!allow(ctx, m)) hits.push(`${f.path.slice(APP.length + 1)}: …${ctx}…`);
    }
  }
  hits.length ? level(label, `${hits.length}: ${hits.slice(0, 3).join(" | ")}`) : pass(label);
};
scan(/(?<![\w$.])eval\s*\(/g, "no eval()", fail);
scan(/(?<![\w$.])new\s+Function\s*\(|(?<![\w$.])Function\s*\(\s*["'`]/g, "no Function() constructor", fail);
scan(/\bset(Timeout|Interval)\s*\(\s*["'`]/g, "no string-evaluated timers", fail);
scan(/\bimportScripts\s*\(/g, "no importScripts()", warn);
scan(/\bimport\s*\(\s*["'`]https?:/g, "no import() of remote URLs", fail);
scan(/\.write\s*\(\s*\w+\s*\)\s*[,;]\s*\w+\.close\s*\(|\bdocument\.write(ln)?\s*\(/g, "no document.write()", warn);
// workers: only the app's own module worker, never one built from a function's source
scan(/\bnew\s+(Shared)?Worker\s*\(/g, "workers start only from the app's engine.worker.mjs", fail,
  (ctx, m) => /^new\s+(Shared)?Worker\s*\(\s*`\$\{[^}]{1,40}\}engine\.worker\.mjs`/.test(ctx.slice(ctx.indexOf(m[0]))));
scan(/createObjectURL\s*\(\s*new\s+Blob\s*\(\s*\[[^\]]{0,400}\]\s*,\s*\{\s*type\s*:\s*["'`](text|application)\/(java|ecma)script/g,
  "no scripts built from blob: URLs", fail);
scan(/["'`]data:(text|application)\/(java|ecma)script/g, "no scripts from data: URLs", fail);
scan(/createElement\s*\(\s*["'`]iframe["'`]\s*\)|<iframe\b/gi, "no iframes (Splunk Cloud-ready guideline)", warn);
scan(/sourceMappingURL=/g, "no source maps", warn);
scan(/(?<![\w$.])debugger\s*;/g, "no debugger statements", warn);
scan(/(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["'][A-Za-z0-9+/_\-]{12,}["']/gi, "no hard-coded credentials", fail);
scan(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g, "no private keys", fail);
// absolute URLs the code could contact: fetch/XHR/WebSocket/EventSource/sendBeacon/new Worker/Image src with a literal http(s) or ws(s) URL
scan(/\b(fetch|open|sendBeacon|WebSocket|EventSource|Worker|SharedWorker)\s*\(\s*(["'`])(https?|wss?):\/\//g, "no calls to absolute external URLs", fail);
const hosts = new Set();
for (const f of js) for (const m of f.data.toString("utf8").matchAll(/(?:https?|wss?):\/\/([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g)) hosts.add(m[1]);
const KNOWN_HARMLESS = new Set(["www.w3.org", "iquilezles.org"]); // XML namespaces; a comment inside a WebGL shader string
const otherHosts = [...hosts].filter((h) => !KNOWN_HARMLESS.has(h));
otherHosts.length ? warn("external host names in the code are namespaces or comments only", otherHosts.join(", ")) : pass("external host names in the code are namespaces or comments only", [...hosts].join(", ") || "none");
let longest = { n: 0 };
for (const f of js) for (const l of f.data.toString("utf8").split("\n")) if (l.length > longest.n) longest = { n: l.length, f: f.path };
longest.n <= 5000 ? pass("JavaScript lines stay reviewable (under 5,000 characters)", `longest ${longest.n} in ${longest.f?.slice(APP.length + 1)}`)
  : warn("JavaScript lines stay reviewable (under 5,000 characters)", `longest ${longest.n} in ${longest.f}`);
const nonAscii = js.filter((f) => /[^\x09\x0a\x0d\x20-\x7e]/.test(f.data.toString("utf8")));
nonAscii.length ? warn("JavaScript is ASCII (Splunk Web serves it without a charset)", nonAscii.map((f) => f.path).join(", ")) : pass("JavaScript is ASCII (Splunk Web serves it without a charset)");

finish();
function finish() {
  const w = Math.max(...results.map((r) => r.check.length), 10);
  for (const r of results) console.log(`${r.status.padEnd(4)}  ${r.check.padEnd(w)}  ${r.detail}`);
  const n = (s) => results.filter((r) => r.status === s).length;
  console.log(`\n${file}: ${n("PASS")} passed, ${n("WARN")} warnings, ${n("FAIL")} failed (heuristic checks, not AppInspect)`);
  process.exit(n("FAIL") ? 1 : 0);
}
