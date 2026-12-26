import { test } from "node:test";
import assert from "node:assert/strict";
import { SparseVectorStore, toSparse, sparseDot, CorruptCollectionError } from "../src/vdb/sparse.js";
import { VectorDB, ConflictError } from "../src/vdb/db.js";
import { MemoryBackend } from "../src/vdb/storage.js";
import { FlatIndex } from "../src/engine/flatindex.js";
import { tune } from "../src/engine/detect.js";

// deterministic pseudo-random sparse unit vectors
function rng(seed) { let s = seed >>> 0; return () => ((s = Math.imul(s ^ (s >>> 15), 0x2c1b3c6d) + 0x6d2b79f5 >>> 0) / 2 ** 32); }
function randomVectors(n, dim, nnz, seed = 1) {
  const r = rng(seed), out = [];
  for (let i = 0; i < n; i++) {
    const v = new Float32Array(dim);
    for (let j = 0; j < nnz; j++) v[Math.floor(r() * (j < 5 ? 16 : dim))] += r() - 0.4; // a few popular dims
    let ss = 0; for (const x of v) ss += x * x;
    const norm = Math.sqrt(ss) || 1;
    for (let j = 0; j < dim; j++) v[j] /= norm;
    out.push(v);
  }
  return out;
}

test("sparse store search equals brute-force dense search (with filters)", () => {
  const dim = 256, V = randomVectors(400, dim, 12, 7);
  const metas = V.map((_, i) => ({ session_id: `s${i}`, entity: `h${i % 37}`, start: i * 60 }));
  const sparse = new SparseVectorStore({ dim }), flat = new FlatIndex(dim);
  sparse.add(V, metas); flat.add(V, metas);
  const Q = randomVectors(30, dim, 12, 99);
  for (const q of Q) {
    for (const opts of [{}, { excludeEntity: "h3" }, { onlyEntity: "h5" }]) {
      const a = sparse.search(q, 5, opts), b = flat.search(q, 5, opts);
      assert.equal(a.length, b.length);
      a.forEach((x, i) => assert.ok(Math.abs(x.score - b[i].score) < 1e-5, `${x.score} vs ${b[i].score}`));
    }
  }
  assert.deepEqual(sparse.search(Q[0], 3, { onlyEntity: "nobody" }), []);
});

test("range search, upsert by session id, soft delete and compact", () => {
  const dim = 64, V = randomVectors(50, dim, 6, 3);
  const s = new SparseVectorStore({ dim });
  s.add(V, V.map((_, i) => ({ session_id: `s${i}`, entity: `h${i % 5}`, start: i })));
  const hits = s.range(V[10], 0.999);
  assert.equal(hits[0].row, 10);
  s.add([V[11]], [{ session_id: "s10", entity: "h0", start: 10 }]); // replaces s10
  assert.equal(s.size, 50);
  assert.equal(s.rowOf("s10"), 50);
  assert.ok(Math.abs(s.search(V[11], 1, { onlyEntity: "h0" })[0].score - 1) < 1e-6);
  s.remove(["s0", 1]);
  assert.equal(s.size, 48);
  s.compact();
  assert.equal(s.n, 48);
  assert.ok(Math.abs(sparseDot(toSparse(V[5]), s.sparse(s.rowOf("s5"))) - 1) < 1e-6);
});

test("tune: sparse fast path equals the FlatIndex reference", () => {
  const dim = 128, V = randomVectors(120, dim, 10, 11);
  const metas = V.map((_, i) => ({ session_id: `s${i}`, entity: `h${i % 9}` }));
  const s = new SparseVectorStore({ dim }), f = new FlatIndex(dim);
  s.add(V, metas); f.add(V, metas);
  const a = tune(s), b = tune(f);
  assert.ok(Math.abs(a.suggested_outlier_threshold - b.suggested_outlier_threshold) < 1e-4);
  assert.ok(Math.abs(a.cross_host_nn[99.5] - b.cross_host_nn[99.5]) < 1e-4);
  assert.equal(a.suggested_cluster_threshold, null); // not tuned: see engine.tune in Python
});

test("VectorDB commit/load round-trip through chunked binary storage", async () => {
  const backend = new MemoryBackend();
  const db = new VectorDB(backend);
  const dim = 2048, V = randomVectors(300, dim, 40, 5);
  const c = await db.collection("baseline", { dim });
  c.add(V, V.map((_, i) => ({ session_id: `s${i}`, entity: `10.0.0.${i % 20}`, start: 1.5e9 + i, signals: i % 7 ? [] : ["rare_peer"] })));
  c.remove(["s3"]);
  const r1 = await db.save("baseline", { docs: [{ session_id: "s1", text: "hello" }], values: { profiles: { a: 1 } } });
  assert.deepEqual(await db.getValue("profiles"), { a: 1 });
  const r2 = await db.save("baseline"); // a new generation replaces the first; documents stay (same lineage)
  assert.notEqual(r2.gen, r1.gen);
  assert.equal((await backend.keys("blobs", `baseline/${r1.gen}/`)).length, 0);

  const db2 = new VectorDB(backend);
  const c2 = await db2.collection("baseline");
  assert.equal(c2.size, 299);
  assert.deepEqual(c2.meta(7), c.meta(7));
  assert.equal(c2.rowOf("s3"), undefined);
  const q = V[42];
  assert.deepEqual(c2.search(q, 4).map((h) => h.row), c.search(q, 4).map((h) => h.row));
  assert.equal((await db2.getDoc("baseline", "s1")).text, "hello");
  assert.equal((await db2.allDocs("baseline")).length, 1);
  assert.deepEqual((await db2.list()).map((x) => x.rows), [299]);

  // replace starts a new document lineage: the old documents go away
  await db2.commit("baseline", c2.clone(), { replace: true, docs: [{ session_id: "s2", text: "new" }] });
  assert.equal(await db2.getDoc("baseline", "s1"), null);
  assert.equal((await db2.getDoc("baseline", "s2")).text, "new");
  assert.equal((await backend.keys("docs", "")).length, 1);

  await db2.drop("baseline");
  assert.equal((await db2.list()).length, 0);
  assert.equal((await backend.keys("blobs", "")).length + (await backend.keys("docs", "")).length, 0);
});

test("VectorDB: a commit from a tab holding an older copy fails and changes nothing", async () => {
  const backend = new MemoryBackend();
  const dim = 64, V = randomVectors(20, dim, 6, 9);
  const tabA = new VectorDB(backend), tabB = new VectorDB(backend);
  const a = await tabA.collection("baseline", { dim });
  const b = await tabB.collection("baseline", { dim });
  a.add(V.slice(0, 10), V.slice(0, 10).map((_, i) => ({ session_id: `a${i}`, entity: "h" })));
  await tabA.save("baseline", { docs: [{ session_id: "a0", text: "A" }], values: { profiles: "A" } });
  b.add(V.slice(10), V.slice(10).map((_, i) => ({ session_id: `b${i}`, entity: "h" })));
  const before = { blobs: await backend.keys("blobs"), docs: await backend.keys("docs") };
  await assert.rejects(tabB.save("baseline", { docs: [{ session_id: "b0", text: "B" }], values: { profiles: "B" } }), ConflictError);
  assert.deepEqual({ blobs: await backend.keys("blobs"), docs: await backend.keys("docs") }, before); // B's arrays/docs cleaned up
  assert.equal(await tabB.getValue("profiles"), "A");
  const fresh = await new VectorDB(backend).collection("baseline");
  assert.equal(fresh.rowOf("a0"), 0);
  assert.equal(fresh.rowOf("b0"), undefined);
  // force (last writer wins) is allowed for the live run
  await tabB.save("baseline", { force: true });
  assert.equal((await new VectorDB(backend).collection("baseline")).rowOf("b0"), 0);
  // tab A is now behind, and is told so
  await assert.rejects(tabA.save("baseline"), ConflictError);
});

test("VectorDB: a commit's function value updates the stored value in the same step; a throwing one changes nothing", async () => {
  const backend = new MemoryBackend();
  const dim = 16, V = randomVectors(4, dim, 3, 5);
  const db = new VectorDB(backend), other = new VectorDB(backend);
  const c = await db.collection("baseline", { dim });
  c.add(V.slice(0, 2), [{ session_id: "a", entity: "h" }, { session_id: "b", entity: "h" }]);
  // no stored value: the update gets undefined
  const seen = [];
  await db.save("baseline", { values: { config: (v) => { seen.push(v); return { cfg: { x: 1 }, settings: { flag: true, keep: "mine" } }; } } });
  assert.deepEqual(seen, [undefined]);
  // another tab saves the value (as Settings does, outside a commit): the next commit's update sees that, not this tab's copy
  await other.setValue("config", { cfg: { x: 2 }, settings: { flag: true, keep: "theirs" } });
  await db.save("baseline", { values: { config: (v) => ({ ...v, settings: { ...v.settings, flag: false } }), tune: undefined } });
  assert.deepEqual(await db.getValue("config"), { cfg: { x: 2 }, settings: { flag: false, keep: "theirs" } });
  // returning undefined deletes the key
  await db.save("baseline", { values: { config: () => undefined } });
  assert.equal(await db.getValue("config"), undefined);
  // an update that throws: no manifest switch, no value written, the commit fails
  await db.setValue("config", { cfg: { x: 3 } });
  const before = await backend.get("kv", "collection:baseline");
  c.add(V.slice(2, 3), [{ session_id: "c", entity: "h" }]);
  await assert.rejects(db.save("baseline", { values: { profiles: "P", config: () => { throw new Error("bad update"); } } }), /bad update/);
  assert.equal(await backend.get("kv", "collection:baseline"), before);
  assert.deepEqual([await db.getValue("config"), await db.getValue("profiles")], [{ cfg: { x: 3 } }, undefined]);
});

test("VectorDB updateValue: a read-modify-write of the stored value, in one step; a throwing update writes nothing", async () => {
  const backend = new MemoryBackend();
  const tab = new VectorDB(backend), other = new VectorDB(backend);
  // no stored value: the update gets undefined, and its result is stored and returned
  const seen = [];
  assert.deepEqual(await tab.updateValue("config", (v) => { seen.push(v); return { cfg: { x: 1 }, settings: { a: 1 } }; }), { cfg: { x: 1 }, settings: { a: 1 } });
  assert.deepEqual(seen, [undefined]);
  // another tab's write since: the update starts from it, not from a copy this tab holds
  await other.setValue("config", { cfg: { x: 2 }, settings: { a: 1, b: "theirs" } });
  await tab.updateValue("config", (v) => ({ ...v, settings: { ...v.settings, a: 2 } }));
  assert.deepEqual(await other.getValue("config"), { cfg: { x: 2 }, settings: { a: 2, b: "theirs" } });
  // a throw: rejected with the update's own error, nothing written
  await assert.rejects(tab.updateValue("config", () => { throw new Error("Invalid settings: x"); }), /Invalid settings: x/);
  assert.deepEqual(await tab.getValue("config"), { cfg: { x: 2 }, settings: { a: 2, b: "theirs" } });
  // undefined deletes it
  assert.equal(await tab.updateValue("config", () => undefined), undefined);
  assert.equal(await tab.getValue("config"), undefined);
});

test("VectorDB updateValueWith: the update sees, in the same step, whether another tab saved or removed a collection since this tab knew it", async () => {
  const backend = new MemoryBackend();
  const dim = 16, V = randomVectors(4, dim, 3, 7);
  const tabA = new VectorDB(backend), tabB = new VectorDB(backend);
  // neither tab has a baseline: unchanged; then A saves one: unchanged for A, changed for B
  const seen = [];
  const note = (tab) => tab.updateValueWith("tune", "baseline", (v, changed) => { seen.push(changed); return { v: (v?.v || 0) + 1 }; });
  await note(tabA);
  assert.deepEqual([await tabA.changedElsewhere("baseline"), await tabB.changedElsewhere("baseline")], [false, false]);
  const a = await tabA.collection("baseline", { dim });
  await tabB.collection("baseline", { dim });
  a.add(V.slice(0, 2), [{ session_id: "a", entity: "h" }, { session_id: "b", entity: "h" }]);
  await tabA.save("baseline");
  assert.deepEqual([await tabA.changedElsewhere("baseline"), await tabB.changedElsewhere("baseline")], [false, true]);
  await note(tabA);
  await note(tabB);
  assert.deepEqual(seen, [false, false, true]);
  // a throw on "changed" writes nothing
  await assert.rejects(tabB.updateValueWith("tune", "baseline", (v, changed) => { if (changed) throw new ConflictError("baseline"); return { v: 99 }; }),
    ConflictError);
  assert.deepEqual(await tabB.getValue("tune"), { v: 3 });
  // once B loads the stored copy it is no longer behind; a drop by A makes B behind again
  const fresh = new VectorDB(backend);
  await fresh.collection("baseline");
  assert.equal(await fresh.changedElsewhere("baseline"), false);
  await tabA.drop("baseline");
  assert.deepEqual([await tabA.changedElsewhere("baseline"), await fresh.changedElsewhere("baseline")], [false, true]);
  // the backend's update with a second key: both read in the same step
  assert.deepEqual(await backend.update("kv", "value:x", (v, w) => ({ v, w }), "value:tune"), { v: undefined, w: { v: 3 } });
  assert.deepEqual(await backend.update("kv", "value:x", (v, w) => ({ n: v.w.v, w })), { n: 3, w: undefined });
});

test("VectorDB: missing or truncated chunks are reported as corrupt", async () => {
  const backend = new MemoryBackend();
  const db = new VectorDB(backend);
  const c = await db.collection("baseline", { dim: 64 });
  const V = randomVectors(10, 64, 6, 4);
  c.add(V, V.map((_, i) => ({ session_id: `s${i}`, entity: "h" })));
  await db.save("baseline");
  const keys = await backend.keys("blobs", "baseline/");
  const victim = keys.find((k) => k.includes("/vals/"));
  await backend.put("blobs", victim, new ArrayBuffer(8));
  await assert.rejects(new VectorDB(backend).collection("baseline"), CorruptCollectionError);
  await backend.del("blobs", victim);
  const db3 = new VectorDB(backend);
  await assert.rejects(db3.collection("baseline"), CorruptCollectionError);
  // the unreadable copy can still be replaced
  const fresh = new SparseVectorStore({ dim: 64 });
  fresh.add(V.slice(0, 2), [{ session_id: "x", entity: "h" }, { session_id: "y", entity: "h" }]);
  await db3.commit("baseline", fresh, { replace: true });
  assert.equal((await new VectorDB(backend).collection("baseline")).size, 2);
});

test("validateParts rejects structurally broken collections", () => {
  const s = new SparseVectorStore({ dim: 32 });
  const V = randomVectors(5, 32, 4, 2);
  s.add(V, V.map((_, i) => ({ session_id: `s${i}`, entity: "h" })));
  const ok = s.toParts();
  assert.equal(SparseVectorStore.fromParts(ok).size, 5);
  const bad = (mut) => { const p = s.toParts(); mut(p); return () => SparseVectorStore.fromParts(p); };
  assert.throws(bad((p) => { p.arrays.cols[0] = 999; }), CorruptCollectionError);
  assert.throws(bad((p) => { p.arrays.vals[1] = NaN; }), CorruptCollectionError);
  assert.throws(bad((p) => { p.arrays.rowPtr[2] = p.arrays.rowPtr[1] - 1; }), CorruptCollectionError);
  assert.throws(bad((p) => { p.header.dim = 0; }), CorruptCollectionError);
});

test("tune with a single host has no cross-host pairs", () => {
  const s = new SparseVectorStore({ dim: 64 });
  const V = randomVectors(30, 64, 6, 8);
  s.add(V, V.map((_, i) => ({ session_id: `s${i}`, entity: "only" })));
  const t = tune(s);
  assert.equal(t.suggested_cluster_threshold, null);
  assert.deepEqual(t.cross_host_nn, {});
  assert.ok(Number.isFinite(t.suggested_outlier_threshold));
});

test("searchWithOwn equals search(k) + search(1, onlyEntity); embedSparse equals toSparse(embedOne)", async () => {
  const dim = 256, V = randomVectors(500, dim, 12, 21);
  const s = new SparseVectorStore({ dim });
  s.add(V, V.map((_, i) => ({ session_id: `s${i}`, entity: `h${i % 23}` })));
  s.remove(["s7", "s8"]);
  for (const [qi, q] of randomVectors(40, dim, 12, 5).entries()) {
    const ent = qi % 5 === 0 ? "nobody" : `h${qi % 23}`;
    const { nn, own } = s.searchWithOwn(q, 3, ent);
    assert.deepEqual(nn.map((h) => [h.row, h.score]), s.search(q, 3).map((h) => [h.row, h.score]));
    assert.deepEqual(own.map((h) => [h.row, h.score]), s.search(q, 1, { onlyEntity: ent }).map((h) => [h.row, h.score]));
  }
  const { HashingEmbedder } = await import("../src/engine/embed.js");
  const emb = new HashingEmbedder(2048);
  for (const tokens of [{ a: 1, b: 2.5, "svc:53/udp": 3 }, {}, { x: 1e-300 }, Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`t${i}`, (i % 7) - 3]))]) {
    const a = emb.embedSparse({ tokens }), b = toSparse(emb.embedOne({ tokens }));
    assert.deepEqual([...a.idx], [...b.idx]);
    assert.deepEqual([...a.val], [...b.val]);
  }
});
