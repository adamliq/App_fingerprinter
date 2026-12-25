// Usage: node tools/parity_dump.mjs <state_dir> <aggs.json> <out.json> [raw.log]
//        node tools/parity_dump.mjs --analyst <cases.json> <out.json>
//        node tools/parity_dump.mjs --lists <cases.json> <out.json>
// Fingerprints + embeds aggregates with the JS engine against a Python-built
// profiles.json, for tests/test_js_parity.py. Also writes each aggregate's
// connection tables (edgeTable, edgeSequence with 40 rows and 5 intervals), the
// triage prompt texts and, with a raw log, the JS parser/sessionizer/aggregator's
// aggregates of it. With --analyst, writes {annotations, analysis} for every
// case of tests/analyst_cases.py (annotateAnomaly + heuristicAnalysis). With --lists, writes
// {problems, networks}: validateKeys of each {approved_sources, asset_roles} case and cidrEntry's
// [version, prefix length] (or null) of each CIDR text.
import { readFileSync, writeFileSync } from "node:fs";
import { ProfileStore, fingerprintAgg, HashingEmbedder, makeConfig, sessionize, aggregate, parseText, NetClassifier,
         edgeTable, edgeSequence, annotateAnomaly, heuristicAnalysis, SYSTEM_PROMPT, CONTEXT, IMPACT_SENTENCE,
         AI_SENTENCE, validateKeys, cidrEntry } from "../src/engine/index.js";

if (process.argv[2] === "--analyst") {
  const [casesPath, outPath] = process.argv.slice(3);
  const cases = JSON.parse(readFileSync(casesPath, "utf8"));
  const results = cases.map((c) => {
    const a = structuredClone(c.anomaly);
    const cfg = makeConfig(c.cfg_overrides);
    const annotations = annotateAnomaly(a, cfg, c.run_warnings);
    return { annotations, analysis: heuristicAnalysis(a, cfg) };
  });
  writeFileSync(outPath, JSON.stringify(results));
  process.exit(0);
}

if (process.argv[2] === "--lists") {
  const [casesPath, outPath] = process.argv.slice(3);
  const { lists, cidrs } = JSON.parse(readFileSync(casesPath, "utf8"));
  writeFileSync(outPath, JSON.stringify({
    problems: lists.map((c) => validateKeys(makeConfig(c))),
    networks: cidrs.map((c) => { const n = cidrEntry(c); return n ? [n.v, n.plen] : null; }),
  }));
  process.exit(0);
}

const [stateDir, aggsPath, outPath, rawLog] = process.argv.slice(2);
const meta = JSON.parse(readFileSync(`${stateDir}/config.json`, "utf8"));
const cfg = makeConfig(meta.config);
const profiles = ProfileStore.fromJSON(JSON.parse(readFileSync(`${stateDir}/profiles.json`, "utf8")));
const { sessions } = JSON.parse(readFileSync(aggsPath, "utf8"));
const emb = new HashingEmbedder(2048);
const out = { fingerprints: [], vectors: [], edge_tables: [], edge_sequences: [], profiles_roundtrip: profiles.toJSON(),
  system_prompt: SYSTEM_PROMPT, context: CONTEXT, impact_sentence: IMPACT_SENTENCE, ai_sentence: AI_SENTENCE };
for (const a of sessions) {
  const fp = fingerprintAgg(a, profiles, cfg);
  out.fingerprints.push(fp);
  out.vectors.push(Array.from(emb.embedOne(fp)));
  out.edge_tables.push(edgeTable(a, 40, 5));
  out.edge_sequences.push(edgeSequence(a, 40, 5));
}
if (rawLog) {
  const nets = new NetClassifier(cfg.internal_nets);
  out.aggs_from_raw = sessionize(parseText(readFileSync(rawLog, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
}
writeFileSync(outPath, JSON.stringify(out));
