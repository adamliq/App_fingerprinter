// Synthetic demo logs from the Python generator, cached in the OS temp dir.
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";

export function demoDir() {
  const dir = process.env.FORTIPRINT_DEMO || join(tmpdir(), "fortiprint-demo-seed7");
  if (!existsSync(join(dir, "live.log"))) {
    execFileSync("python3", ["-m", "fortiprint", "synth", "--out", dir], { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
  }
  return dir;
}
