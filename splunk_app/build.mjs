// Builds the browser bundles into the Splunk app:
//   fortiprint/appserver/static/pages/fortiprint.js      page (IIFE; Splunk prepends an i18n preamble to .js)
//   fortiprint/appserver/static/pages/engine.host.mjs    engine (ESM; .mjs is served untouched)
//   fortiprint/appserver/static/pages/engine.worker.mjs  module-worker shell importing ./engine.host.mjs
// and fortiprint/THIRD-PARTY-NOTICES.txt from the packages that end up in them and the third-party data they carry
// (each src/engine/generated/intel_c<n>.json table, with its attribution from licenses/cisa-<n>.txt).
//
//   node build.mjs            production build
//   node build.mjs --dev      unminified, with inline source maps
import * as esbuild from "esbuild";
import { readFileSync, writeFileSync, existsSync, readdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dev = process.argv.includes("--dev");
const outDir = join(here, "fortiprint", "appserver", "static", "pages");
const pkg = JSON.parse(readFileSync(join(here, "package.json"), "utf8"));
const appConf = readFileSync(join(here, "fortiprint", "default", "app.conf"), "utf8");
const version = (appConf.match(/^\s*version\s*=\s*(\S+)/m) || [])[1] || pkg.version;

// graphology's ForceAtlas2 and Noverlap ship helpers.createWorker, which builds a Worker from a
// blob: URL. FortiPrint runs the synchronous layouts only, so the helper is dead code; replace it
// with a stub so the bundles hold no blob: worker (and fail the build if the library changes).
const noBlobWorkers = {
  name: "fortiprint-no-blob-workers",
  setup(b) {
    b.onLoad({ filter: /graphology-layout-(forceatlas2|noverlap)[\\/]helpers\.js$/ }, (args) => {
      const src = readFileSync(args.path, "utf8");
      const re = /exports\.createWorker = function createWorker\(fn\) \{[\s\S]*?\n\};/;
      if (!re.test(src)) throw new Error(`createWorker not found in ${args.path}; review the stub in build.mjs`);
      return { contents: src.replace(re, 'exports.createWorker = function createWorker() { throw new Error("worker layouts are not bundled"); };'), loader: "js" };
    });
  },
};

const common = {
  bundle: true,
  minify: !dev,
  plugins: [noBlobWorkers],
  sourcemap: dev ? "inline" : false,
  // keep minified lines short enough to review; a soft limit (esbuild cannot split long
  // expressions or strings, so a few library lines run to about 2,000 characters)
  lineLimit: 500,
  target: ["chrome109", "edge109", "firefox115", "safari16.4"],
  // licence comments inside bundled code go to <outfile>.LEGAL.txt, which is folded into
  // THIRD-PARTY-NOTICES.txt below and then deleted
  legalComments: "external",
  logLevel: "info",
  metafile: true,
  define: { __FP_VERSION__: JSON.stringify(version), "process.env.NODE_ENV": JSON.stringify(dev ? "development" : "production") },
  charset: "ascii", // escape non-ASCII: Splunk Web serves .js and .mjs without a charset
};

// the worker imports the host as a sibling module instead of bundling a second copy
const hostExternal = {
  name: "fortiprint-host-external",
  setup(b) { b.onResolve({ filter: /^fortiprint-host$/ }, () => ({ path: "./engine.host.mjs", external: true })); },
};

const builds = await Promise.all([
  esbuild.build({
    ...common, entryPoints: [join(here, "src/ui/main.jsx")], outfile: join(outDir, "fortiprint.js"), format: "iife",
    jsx: "automatic", jsxImportSource: "preact", loader: { ".css": "text" },
  }),
  esbuild.build({ ...common, entryPoints: [join(here, "src/worker/host_entry.js")], outfile: join(outDir, "engine.host.mjs"), format: "esm" }),
  esbuild.build({ ...common, entryPoints: [join(here, "src/worker/entry.js")], outfile: join(outDir, "engine.worker.mjs"), format: "esm", plugins: [noBlobWorkers, hostExternal] }),
]);

// ---- third-party notices for every npm package that was bundled
const used = new Map();
for (const b of builds) {
  for (const input of Object.keys(b.metafile.inputs)) {
    const m = input.match(/node_modules\/((?:@[^/]+\/)?[^/]+)\//);
    if (m) used.set(m[1], resolve(here, input.slice(0, input.indexOf(m[1]) + m[1].length)));
  }
}
const notices = [
  `FortiPrint ${version} bundles the following third-party packages (from npm) and data.`,
  "Each package is redistributed under its own licence, reproduced below; the third-party data and its attribution follow.", "",
];
// npm "repository" is an object with a git URL or a shorthand string such as "owner/repo"
function repoUrl(r) {
  const u = typeof r === "string" ? r : r?.url || "";
  if (/^[\w.-]+\/[\w.-]+$/.test(u)) return `https://github.com/${u}`;
  return u.replace(/^github:/, "https://github.com/").replace(/^git\+/, "").replace(/^git:\/\//, "https://").replace(/\.git$/, "");
}
// A package that ships no licence file gets the upstream text kept in licenses/<name>.LICENSE.txt.
// NOTICE files (Apache-2.0 section 4d) and the extra licences a package keeps in licenses/ are
// reproduced too, and a licence file that disagrees with package.json's declaration is named.
for (const [name, dir] of [...used.entries()].sort()) {
  const p = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const files = readdirSync(dir);
  const lic = files.find((f) => /^(licen[cs]e|copying)(\.|$)/i.test(f));
  const fallback = join(here, "licenses", `${name}.LICENSE.txt`);
  let text, from = "";
  if (lic) text = readFileSync(join(dir, lic), "utf8").trim();
  else if (existsSync(fallback)) { text = readFileSync(fallback, "utf8").trim(); from = "The npm package ships no licence file; this is the upstream project's licence."; }
  else throw new Error(`${name} ships no licence file: add its upstream licence as licenses/${name}.LICENSE.txt`);
  const declared = p.license || "unspecified";
  const actual = /Apache License\s+Version 2\.0/i.test(text) ? "Apache-2.0" : null;
  const label = actual && actual !== declared ? `${actual} (the licence file; package.json declares ${declared})` : declared;
  notices.push("=".repeat(78), `${name} ${p.version}  -  ${label}`, p.homepage || repoUrl(p.repository), "-".repeat(78));
  if (from) notices.push(from, "");
  notices.push(text, "");
  const notice = files.find((f) => /^notice(\.|$)/i.test(f));
  if (notice) notices.push("-".repeat(78), `${name} ${notice}`, "-".repeat(78), readFileSync(join(dir, notice), "utf8").trim(), "");
  // attributions that only the upstream source files carry (e.g. umap-js's BSD-3-Clause origin)
  const extraNotice = join(here, "licenses", `${name}.NOTICE.txt`);
  if (existsSync(extraNotice)) notices.push("-".repeat(78), `${name} source headers`, "-".repeat(78), readFileSync(extraNotice, "utf8").trim(), "");
  if (existsSync(join(dir, "licenses"))) {
    for (const extra of readdirSync(join(dir, "licenses")).sort()) {
      notices.push("-".repeat(78), `${name} licenses/${extra}`, "-".repeat(78), readFileSync(join(dir, "licenses", extra), "utf8").trim(), "");
    }
  }
}
// licence comments esbuild found inside the bundled code (e.g. regenerator-runtime in sigma)
// (esbuild lists them as "<file>:" followed by the indented comment; the same file can appear
// in more than one bundle)
const legal = new Set();
for (const f of ["fortiprint.js", "engine.host.mjs", "engine.worker.mjs"]) {
  const path = join(outDir, `${f}.LEGAL.txt`);
  if (!existsSync(path)) continue;
  const text = readFileSync(path, "utf8").replace(/^\s*Bundled license information:\s*/, "");
  for (const entry of text.split(/\n(?=\S[^\n]*:\n)/)) if (entry.trim()) legal.add(entry.trim());
  rmSync(path);
}
if (legal.size) {
  notices.push("=".repeat(78), "Licence comments found in the bundled code", "-".repeat(78), [...legal].join("\n\n"), "");
}
// third-party data: every compiled indicator table the engine can carry (src/engine/generated/intel_c<n>.json, made by
// python -m fortiprint.intel compile) gets its attribution, licenses/cisa-<n>.txt; a table without one fails the build
const genDir = join(here, "src", "engine", "generated");
for (const name of readdirSync(genDir).filter((f) => /^intel_c\d+\.json$/.test(f)).sort()) {
  const n = name.match(/^intel_c(\d+)\.json$/)[1];
  const attribution = join(here, "licenses", `cisa-${n}.txt`);
  if (!existsSync(attribution)) throw new Error(`${name} has no attribution: add it as licenses/cisa-${n}.txt`);
  notices.push("=".repeat(78), `Third-party data: cisa-${n}`, "-".repeat(78), readFileSync(attribution, "utf8").trim(), "");
}
writeFileSync(join(here, "fortiprint", "THIRD-PARTY-NOTICES.txt"), notices.join("\n"));

// ---- sanity checks on the output
for (const f of ["fortiprint.js", "engine.host.mjs", "engine.worker.mjs"]) {
  const text = readFileSync(join(outDir, f), "utf8");
  const longest = text.split("\n").reduce((m, l) => Math.max(m, l.length), 0);
  const kb = (Buffer.byteLength(text) / 1024).toFixed(0);
  console.log(`${f.padEnd(20)} ${kb.padStart(6)} KiB  longest line ${longest}`);
  if (/\beval\s*\(/.test(text)) console.warn(`  warning: ${f} contains eval(`);
  // charset "ascii" escapes strings and identifiers but not every literal (a regular expression keeps its characters):
  // Splunk Web serves the files without a charset, so a non-ASCII character fails the build
  const odd = [...text.matchAll(/[^\x00-\x7f]/g)];
  if (odd.length) {
    const at = (i) => `line ${text.slice(0, i).split("\n").length}: ${JSON.stringify(text.slice(Math.max(0, i - 40), i + 40))}`;
    throw new Error(`${f} has ${odd.length} non-ASCII character(s); escape them in the source (\\uXXXX). First at ${at(odd[0].index)}`);
  }
}
if (!existsSync(join(outDir, "engine.host.mjs"))) throw new Error("engine.host.mjs missing");
// the indicator tables belong in engine.host.mjs only (src/worker/host.js imports src/engine/intel_table.js): a page or worker
// shell that reaches a table or its decoder, through any import, fails the build (tools/check_package.mjs checks the files)
for (const [f, b] of [["fortiprint.js", builds[0]], ["engine.worker.mjs", builds[2]]]) {
  const table = Object.keys(b.metafile.inputs).filter((p) => /(^|\/)src\/engine\/(generated\/intel_c\d+\.json|intel_table\.js)$/.test(p));
  if (table.length) throw new Error(`${f} would carry the indicator table (${table.join(", ")}): only src/worker/host.js may import src/engine/intel_table.js`);
}
console.log(`bundled packages: ${[...used.keys()].sort().join(", ")}`);
