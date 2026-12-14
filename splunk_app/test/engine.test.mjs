import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { subnetOf, NetClassifier, parseLine, pyFixed, tokenHash, makeConfig, parseText, sessionize, aggregate,
         buildBaseline, detect, HashingEmbedder, FlatIndex, analyseAll, tune } from "../src/engine/index.js";
import { SparseVectorStore } from "../src/vdb/sparse.js";
import { demoDir } from "./_demo.mjs";

test("subnetOf matches Python ipaddress formatting", () => {
  const cases = ["10.1.2.3", "2001:db8:0:0:1::5", "fe80::1", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", "::1", "::ffff:10.1.2.3", "not-an-ip"];
  const py = JSON.parse(execFileSync("python3", ["-c", `
import json,sys
sys.path.insert(0, "..")
from fortiprint.config import subnet_of, NetClassifier, DEFAULT_INTERNAL
cs = ${JSON.stringify(cases)}
nc = NetClassifier(DEFAULT_INTERNAL)
print(json.dumps([[subnet_of(c), nc.is_internal(c)] for c in cs]))`]).toString());
  const nc = new NetClassifier(makeConfig().internal_nets);
  assert.deepEqual(cases.map((c) => [subnetOf(c), nc.isInternal(c)]), py);
});

test("python-compatible rounding", () => {
  assert.equal(pyFixed(2.5, 0), "2");
  assert.equal(pyFixed(3.5, 0), "4");
  assert.equal(pyFixed(0.125, 2), "0.12");
  assert.equal(pyFixed(1.005, 2), "1.00"); // binary value is below the tie
  assert.equal(pyFixed(59.99, 0), "60");
});

test("token hash is stable", () => {
  assert.equal(tokenHash("svc:443/tcp"), tokenHash("svc:443/tcp"));
  const py = Number(execFileSync("python3", ["-c", "import sys; sys.path.insert(0,'..'); from fortiprint.embed import token_hash; print(token_hash('svc:443/tcp'))"]).toString());
  assert.equal(tokenHash("svc:443/tcp"), py);
});

test("kv parser handles quoted values and nanosecond eventtime", () => {
  const f = parseLine('date=2026-12-10 time=09:12:01 eventtime=1796893921000000000 type="traffic" srcip=10.0.0.1 dstip=10.0.0.2 dstport=445 proto=6 action="deny" msg="a \\"quoted\\" value"');
  assert.equal(f.service, "445/tcp");
  assert.equal(f.blocked, true);
  assert.equal(f.ts, 1796893921);
});

test("interim statistics logs and logtraffic-start logs are not flows (as in parser.py)", () => {
  const base = 'date=2026-12-10 time=09:00:00 type="traffic" srcip=10.0.0.1 dstip=10.0.0.2 dstport=443 proto=6';
  assert.equal(parseLine(`logid="0000000020" ${base} action="accept" sentdelta=10`), null);
  assert.equal(parseLine(`logid="0000000013" ${base} action="start"`), null);
  assert.ok(parseLine(`logid="0000000013" ${base} action="close"`));
});

test("end-to-end in JS on the synthetic demo", async () => {
  const DEMO = demoDir();
  const cfg = makeConfig();
  const nets = new NetClassifier(cfg.internal_nets);
  const toAggs = (p) => sessionize(parseText(readFileSync(p, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
  const emb = new HashingEmbedder();
  const store = new SparseVectorStore({ dim: emb.dim });
  const baseAggs = toAggs(`${DEMO}/baseline.log`), liveAggs = toAggs(`${DEMO}/live.log`);
  const profiles = await buildBaseline(baseAggs, cfg, emb, store);
  const report = analyseAll(await detect(liveAggs, { cfg, profiles, embedder: emb, store }));
  // the dense reference index gives the same detections and scores
  const flat = new FlatIndex(emb.dim);
  const profiles2 = await buildBaseline(baseAggs, cfg, emb, flat);
  const ref = await detect(liveAggs, { cfg, profiles: profiles2, embedder: emb, store: flat });
  assert.equal(ref.anomalies.length, report.anomalies.length);
  ref.results.forEach((r, i) => assert.ok(Math.abs(r.nn_score - report.results[i].nn_score) < 1e-5));
  const hosts = new Set(report.anomalies.map((a) => a.entity));
  assert.deepEqual([...hosts].sort(), ["10.10.1.15", "10.10.1.23", "10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]);
  assert.equal(report.anomalies.filter((a) => a.types.includes("CLUSTER")).length, 4);
  const t = tune(store);
  assert.ok(t.suggested_outlier_threshold > 0.5 && t.suggested_outlier_threshold < 1);

  // cluster_max_nn: only sessions without a near-exact baseline match may form a CLUSTER (bots score ~0.54)
  const nnOf = new Map(report.results.map((r) => [r.session_id, r.nn_score]));
  const botNN = report.anomalies.filter((a) => a.types.includes("CLUSTER")).map((a) => nnOf.get(a.session_id));
  assert.ok(botNN.every((s) => s < cfg.cluster_max_nn));
  const r3 = await detect(liveAggs, { cfg: { ...cfg, cluster_max_nn: Math.min(...botNN) - 0.01 }, profiles, embedder: emb, store });
  assert.equal(r3.anomalies.filter((a) => a.types.includes("CLUSTER")).length, 0, "a group the baseline already knows is not a cluster");
});
