import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";

const root = new URL("..", import.meta.url).pathname;
const run = (args) => execFileSync(process.execPath, args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

test("package.mjs is reproducible and its .spl passes the heuristic package checks", () => {
  const a = mkdtempSync(join(tmpdir(), "spl-a-")), b = mkdtempSync(join(tmpdir(), "spl-b-"));
  run(["package.mjs", "--out", a]);
  run(["package.mjs", "--out", b]);
  const [name] = readdirSync(a).filter((f) => f.endsWith(".spl"));
  assert.match(name, /^fortiprint-\d+\.\d+\.\d+\.spl$/);
  assert.ok(readFileSync(join(a, name)).equals(readFileSync(join(b, name))), "two runs give the same bytes");
  const sha = readFileSync(join(a, `${name}.sha256`), "utf8");
  assert.match(sha, new RegExp(`^[0-9a-f]{64}  ${name.replace(/\./g, "\\.")}\\n$`));
  const out = run(["tools/check_package.mjs", join(a, name)]); // exits 1 on any FAIL
  assert.match(out, / 0 failed /);
});
