// Builds the browser bundles into the Splunk app:
//   fortiprint/appserver/static/pages/fortiprint.js      page (IIFE; Splunk prepends an i18n preamble to .js)
//   fortiprint/appserver/static/pages/engine.host.mjs    engine (ESM; .mjs is served untouched)
//   fortiprint/appserver/static/pages/engine.worker.mjs  module-worker shell importing ./engine.host.mjs
// and fortiprint/THIRD-PARTY-NOTICES.txt from the packages that end up in them.
//
//   node build.mjs            production build
//   node build.mjs --dev      unminified, with inline source maps
import * as esbuild from "esbuild";
import { readFileSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dev = process.argv.includes("--dev");
const outDir = join(here, "fortiprint", "appserver", "static", "pages");
const pkg = JSON.parse(readFileSync(join(here, "package.json"), "utf8"));
const appConf = readFileSync(join(here, "fortiprint", "default", "app.conf"), "utf8");
const version = (appConf.match(/^\s*version\s*=\s*(\S+)/m) || [])[1] || pkg.version;

const common = {
  bundle: true,
  minify: !dev,
  sourcemap: dev ? "inline" : false,
  // AppInspect scans line by line; keep lines short so minified code stays reviewable
  lineLimit: 500,
  target: ["chrome109", "edge109", "firefox115", "safari16.4"],
  legalComments: "none", // collected into THIRD-PARTY-NOTICES.txt instead
  logLevel: "info",
  metafile: true,
  define: { __FP_VERSION__: JSON.stringify(version), "process.env.NODE_ENV": JSON.stringify(dev ? "development" : "production") },
  charset: "utf8",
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
  esbuild.build({ ...common, entryPoints: [join(here, "src/worker/entry.js")], outfile: join(outDir, "engine.worker.mjs"), format: "esm", plugins: [hostExternal] }),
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
  `FortiPrint ${version} bundles the following third-party packages (from npm).`,
  "Each is redistributed under its own licence, reproduced below.", "",
];
for (const [name, dir] of [...used.entries()].sort()) {
  const p = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const lic = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.|$)/i.test(f));
  notices.push("=".repeat(78), `${name} ${p.version}  -  ${p.license || "see licence text"}`, p.homepage || p.repository?.url || "", "-".repeat(78));
  notices.push(lic ? readFileSync(join(dir, lic), "utf8").trim() : `(no licence file shipped; package.json declares ${p.license})`, "");
}
writeFileSync(join(here, "fortiprint", "THIRD-PARTY-NOTICES.txt"), notices.join("\n"));

// ---- sanity checks on the output
for (const f of ["fortiprint.js", "engine.host.mjs", "engine.worker.mjs"]) {
  const text = readFileSync(join(outDir, f), "utf8");
  const longest = text.split("\n").reduce((m, l) => Math.max(m, l.length), 0);
  const kb = (Buffer.byteLength(text) / 1024).toFixed(0);
  console.log(`${f.padEnd(20)} ${kb.padStart(6)} KiB  longest line ${longest}`);
  if (/\beval\s*\(/.test(text)) console.warn(`  warning: ${f} contains eval(`);
}
if (!existsSync(join(outDir, "engine.host.mjs"))) throw new Error("engine.host.mjs missing");
console.log(`bundled packages: ${[...used.keys()].sort().join(", ")}`);
