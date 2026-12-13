// Usage: node tools/parity_dump.mjs <state_dir> <aggs.json> <out.json>
// Fingerprints + embeds aggregates with the JS engine against a Python-built
// profiles.json, for tests/test_js_parity.py.
import { readFileSync, writeFileSync } from "node:fs";
import { ProfileStore, fingerprintAgg, HashingEmbedder, makeConfig, sessionize, aggregate, parseText, NetClassifier } from "../src/engine/index.js";

const [stateDir, aggsPath, outPath, rawLog] = process.argv.slice(2);
const meta = JSON.parse(readFileSync(`${stateDir}/config.json`, "utf8"));
const cfg = makeConfig(meta.config);
const profiles = ProfileStore.fromJSON(JSON.parse(readFileSync(`${stateDir}/profiles.json`, "utf8")));
const { sessions } = JSON.parse(readFileSync(aggsPath, "utf8"));
const emb = new HashingEmbedder(2048);
const out = { fingerprints: [], vectors: [], profiles_roundtrip: profiles.toJSON() };
for (const a of sessions) {
  const fp = fingerprintAgg(a, profiles, cfg);
  out.fingerprints.push(fp);
  out.vectors.push(Array.from(emb.embedOne(fp)));
}
if (rawLog) {
  const nets = new NetClassifier(cfg.internal_nets);
  out.aggs_from_raw = sessionize(parseText(readFileSync(rawLog, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
}
writeFileSync(outPath, JSON.stringify(out));
