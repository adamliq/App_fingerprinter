// Why the 20,000-host botnet is flagged as OUTLIER and not CLUSTER.
// Builds the baseline in time order, fingerprints the four bots' 03:00 sessions
// the way detect does, and prints each one's signals, its best baseline match
// and the pairwise similarity a CLUSTER link needs (cluster_threshold, 0.97).
// Usage: node --max-old-space-size=8000 botnet_similarity.mjs <dir> d02.json,...,d06.json d07.json
// (SessionAgg JSON from sessionize_logs.mjs or spl_bench --sliced --rows)
import { readFileSync } from "node:fs";
const R = new URL("../../src", import.meta.url).pathname;
const E = await import(`${R}/engine/index.js`);
const { SparseVectorStore, sparseDot } = await import(`${R}/vdb/sparse.js`);
const [dir, baseFiles, liveFile] = process.argv.slice(2);
const load = (f) => JSON.parse(readFileSync(`${dir}/${f}`, "utf8"));
const byStart = (a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0);
const base = baseFiles.split(",").flatMap(load).sort(byStart);
const live = load(liveFile);
const BOTS = /^10\.20\.1\.8[5-8]$/;

const cfg = E.makeConfig(), emb = new E.HashingEmbedder(), prof = new E.ProfileStore();
const fps = E.fingerprintInOrder(base, prof, cfg);
const st = new SparseVectorStore({ name: "b" });
st.add(fps.map((f) => emb.embedSparse(f)), fps.map((f) => ({ session_id: f.session_id, entity: f.entity, start: f.start })));
const hhmm = (t) => new Date(t * 1000).toISOString().slice(11, 16);
const bots = live.filter((a) => BOTS.test(a.entity) && hhmm(a.start) >= "02:55" && hhmm(a.start) <= "03:20")
  .map((a) => { const fp = E.fingerprintAgg(a, prof, cfg); return { a, fp, v: emb.embedSparse(fp) }; });

console.log(`baseline ${base.length} sessions; thresholds: outlier < ${cfg.outlier_threshold}, cluster link >= ${cfg.cluster_threshold}, cluster_max_nn ${cfg.cluster_max_nn}`);
for (const b of bots) {
  const { nn } = st.searchWithOwn(b.v, 1, b.a.entity);
  const sig = b.fp.signals.map((s) => `${s.kind}:${s.severity}`).sort().join(" ");
  console.log(`${b.a.entity}@${hhmm(b.a.start)} nn=${nn[0].score.toFixed(4)} signals: ${sig}`);
}
for (let i = 0; i < bots.length; i++) for (let j = i + 1; j < bots.length; j++)
  console.log(`${bots[i].a.entity} ~ ${bots[j].a.entity}: ${sparseDot(bots[i].v, bots[j].v).toFixed(4)}`);
