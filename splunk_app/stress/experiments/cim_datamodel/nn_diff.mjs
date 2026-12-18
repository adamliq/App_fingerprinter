#!/usr/bin/env node
// nn_diff.mjs MEASURE REF VAR [VAR...] - per-session comparison of dump_nn.mjs outputs.
import { readFileSync } from "node:fs";
const [M, ref, ...vars] = process.argv.slice(2);
const L = (v) => JSON.parse(readFileSync(`${M}/${v}/nn.json`, "utf8"));
const truthHosts = (v) => new Set(JSON.parse(readFileSync(`${M}/${v}/truth.json`, "utf8")).attacks.flatMap((a) => a.hosts));
const R = L(ref), atk = truthHosts(ref);
const key = (s) => `${s[0]} ${s[1]}`;
const Rm = new Map(R.sessions.map((s) => [key(s), s]));
const summ = (D, thr) => { const b = D.sessions.filter((s) => !atk.has(s[0]));
  return { benign_outlier_at_thr: b.filter((s) => s[2] < thr).length, benign_flagged_any: b.filter((s) => s[3]).length }; };
console.log(`${ref}: thr=${R.thresholds.outlier} sessions=${R.sessions.length}`, JSON.stringify(summ(R, R.thresholds.outlier)));
for (const v of vars) {
  const D = L(v), Dm = new Map(D.sessions.map((s) => [key(s), s]));
  const onlyV = D.sessions.filter((s) => !Rm.has(key(s))), onlyR = R.sessions.filter((s) => !Dm.has(key(s)));
  console.log(`\n== ${v}: thr=${D.thresholds.outlier} sessions=${D.sessions.length} (new ${onlyV.length}, gone ${onlyR.length})`);
  console.log(`  own thr: ${JSON.stringify(summ(D, D.thresholds.outlier))}; at ${ref}'s thr ${R.thresholds.outlier}: ${JSON.stringify(summ(D, R.thresholds.outlier))}`);
  const both = D.sessions.filter((s) => Rm.has(key(s)) && !atk.has(s[0]));
  const d = both.map((s) => s[2] - Rm.get(key(s))[2]).sort((a, b) => a - b);
  const q = (p) => d[Math.min(d.length - 1, Math.floor(p * d.length))].toFixed(4);
  console.log(`  benign sessions in both: ${both.length}; nn change p1 ${q(0.01)} p50 ${q(0.5)} p99 ${q(0.99)}; changed>0.001: ${d.filter((x) => Math.abs(x) > 0.001).length}`);
  const newB = onlyV.filter((s) => !atk.has(s[0]));
  console.log(`  new sessions (benign ${newB.length}): flagged ${newB.filter((s) => s[3]).length}; with new_host signal ${newB.filter((s) => s[5].includes("new_host")).length}; flows<=6: ${newB.filter((s) => s[4] <= 6).length}`);
  const Rflag = new Set(R.sessions.filter((s) => s[3] && !atk.has(s[0])).map(key));
  for (const s of D.sessions.filter((s) => s[3] && !atk.has(s[0]) && !Rflag.has(key(s)))) {
    const r = Rm.get(key(s));
    console.log(`  + ${key(s)} ${s[3]} nn=${s[2]} flows=${s[4]} | in ${ref}: ${r ? `nn=${r[2]} flows=${r[4]} (${r[2] < D.thresholds.outlier ? "below this variant's thr already" : "score fell"})` : "session did not exist"}`);
  }
  for (const s of R.sessions.filter((s) => s[3] && !atk.has(s[0]))) { const x = Dm.get(key(s)); if (!x || !x[3]) console.log(`  - ${key(s)} ${s[3]} nn=${s[2]} -> ${x ? `nn=${x[2]} ${x[3] || "unflagged"}` : "gone"}`); }
  const ak = D.sessions.filter((s) => atk.has(s[0]) && s[3]);
  console.log(`  attack flagged sessions: ${ak.map((s) => `${s[0]} ${s[3]} nn=${s[2]} margin=${(D.thresholds.outlier - s[2]).toFixed(4)}`).join("; ")}`);
}
const ak = R.sessions.filter((s) => atk.has(s[0]) && s[3]);
console.log(`\n${ref} attack flagged sessions: ${ak.map((s) => `${s[0]} ${s[3]} nn=${s[2]} margin=${(R.thresholds.outlier - s[2]).toFixed(4)}`).join("; ")}`);
