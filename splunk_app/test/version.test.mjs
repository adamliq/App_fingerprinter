import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { APP_VERSION, FORMAT_VERSION } from "../src/engine/version.js";

const read = (rel) => readFileSync(new URL(`../${rel}`, import.meta.url), "utf8");

// [stanza] key = value pairs of a .conf file (comments and blank lines skipped)
function conf(text) {
  const out = {};
  let cur = null;
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const st = t.match(/^\[([^\]]+)\]$/);
    if (st) { cur = out[st[1]] = {}; continue; }
    const kv = t.match(/^([^=]+?)\s*=\s*(.*)$/);
    if (kv && cur) cur[kv[1]] = kv[2];
  }
  return out;
}

test("version (§7.2): APP_VERSION equals package.json, package-lock.json and app.conf; build follows it", () => {
  assert.equal(APP_VERSION, "0.4.1");
  assert.equal(FORMAT_VERSION, 2);
  assert.equal(JSON.parse(read("package.json")).version, APP_VERSION);
  const lock = JSON.parse(read("package-lock.json"));
  assert.equal(lock.version, APP_VERSION);
  assert.equal(lock.packages[""].version, APP_VERSION);
  const app = conf(read("fortiprint/default/app.conf"));
  assert.equal(app.launcher.version, APP_VERSION);
  assert.equal(app.id.version, APP_VERSION);
  const [maj, min, pat] = APP_VERSION.split(".").map(Number);
  assert.equal(app.install.build, String(maj * 10000 + min * 100 + pat));
  assert.equal(app.install.build, "401");
  assert.ok(app.launcher.description.length <= 200, `the launcher description has ${app.launcher.description.length} characters`);
});
