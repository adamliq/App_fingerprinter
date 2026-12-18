// File formats the browser engine reads and writes:
//  * .npy (float32, C order)   - vectors.npy from a Python `fortiprint baseline` state dir
//  * .fpvdb bundle             - a portable snapshot of the browser baseline
//                                (config + host profiles + vector collection + docs)
//                                so analysts can share a baseline without a server.
import { SparseVectorStore, TYPED } from "../vdb/sparse.js";
import { parseHosts } from "../splunk/spl.js";

export function parseNpy(buf) {
  const u8 = new Uint8Array(buf);
  if (u8[0] !== 0x93 || String.fromCharCode(...u8.slice(1, 6)) !== "NUMPY") throw new Error("not a .npy file");
  const major = u8[6];
  const dv = new DataView(buf instanceof ArrayBuffer ? buf : u8.buffer, u8.byteOffset);
  const hlen = major >= 2 ? dv.getUint32(8, true) : dv.getUint16(8, true);
  const hstart = major >= 2 ? 12 : 10;
  const header = new TextDecoder().decode(u8.slice(hstart, hstart + hlen));
  const descr = /'descr':\s*'([^']+)'/.exec(header)?.[1];
  const fortran = /'fortran_order':\s*True/.test(header);
  const shape = (/'shape':\s*\(([^)]*)\)/.exec(header)?.[1] || "").split(",").map((s) => s.trim()).filter(Boolean).map(Number);
  if (descr !== "<f4" || fortran || shape.length !== 2) throw new Error(`unsupported .npy (${descr}, fortran=${fortran}, shape=${shape})`);
  const off = hstart + hlen;
  const need = shape[0] * shape[1] * 4;
  if (!Number.isSafeInteger(need) || u8.length - off < need) {
    throw new Error(`.npy is truncated: header says ${shape.join("x")} float32 (${need} bytes) but ${u8.length - off} bytes follow`);
  }
  // view in place when aligned (no copy of a possibly large file), else copy once
  const data = (u8.byteOffset + off) % 4 === 0
    ? new Float32Array(u8.buffer, u8.byteOffset + off, shape[0] * shape[1])
    : new Float32Array(u8.slice(off, off + need).buffer);
  return { shape, data };
}

const MAGIC = "FPVDB-BUNDLE\n";

/**
 * Encode {meta (JSON), collections: {name: SparseVectorStore}, docs: {name: [doc]}} to one ArrayBuffer:
 * MAGIC | u32 jsonLen | json | padding to 8 | sections back to back (8-byte aligned).
 * Sections are the typed arrays of each collection, then each collection's
 * documents as NDJSON (version 2), so no single string has to hold them all.
 */
export function encodeBundle({ meta, collections, docs = {} }) {
  const layout = {}, docsLayout = {};
  const blobs = [];
  let off = 0;
  const push = (u8) => {
    blobs.push(u8); off += u8.length;
    const pad = (8 - (off % 8)) % 8;
    if (pad) { blobs.push(new Uint8Array(pad)); off += pad; }
  };
  for (const [name, store] of Object.entries(collections)) {
    const { header, arrays } = store.toParts();
    layout[name] = { header, arrays: {} };
    for (const [arr, ta] of Object.entries(arrays)) {
      layout[name].arrays[arr] = { offset: off, bytes: ta.byteLength };
      push(new Uint8Array(ta.buffer, ta.byteOffset, ta.byteLength));
    }
  }
  const enc = new TextEncoder();
  for (const [name, list] of Object.entries(docs)) {
    const start = off;
    let bytes = 0;
    for (const d of list) { const u = enc.encode(JSON.stringify(d) + "\n"); blobs.push(u); off += u.length; bytes += u.length; }
    const pad = (8 - (off % 8)) % 8;
    if (pad) { blobs.push(new Uint8Array(pad)); off += pad; }
    docsLayout[name] = { offset: start, bytes, count: list.length };
  }
  const json = enc.encode(JSON.stringify({ format: "fpvdb-bundle", version: 2, meta, layout, docs_layout: docsLayout }));
  const magic = enc.encode(MAGIC);
  let headLen = magic.length + 4 + json.length;
  headLen += (8 - (headLen % 8)) % 8;
  const out = new Uint8Array(headLen + off);
  out.set(magic, 0);
  new DataView(out.buffer).setUint32(magic.length, json.length, true);
  out.set(json, magic.length + 4);
  let p = headLen;
  for (const b of blobs) { out.set(b, p); p += b.length; }
  return out.buffer;
}

export function decodeBundle(buf) {
  const u8 = new Uint8Array(buf);
  const magic = new TextEncoder().encode(MAGIC);
  if (u8.length < magic.length + 4) throw new Error("not a fortiprint .fpvdb bundle");
  for (let i = 0; i < magic.length; i++) if (u8[i] !== magic[i]) throw new Error("not a fortiprint .fpvdb bundle");
  const jsonLen = new DataView(u8.buffer, u8.byteOffset).getUint32(magic.length, true);
  if (magic.length + 4 + jsonLen > u8.length) throw new Error("bundle is truncated");
  const head = JSON.parse(new TextDecoder().decode(u8.subarray(magic.length + 4, magic.length + 4 + jsonLen)));
  if (head.format !== "fpvdb-bundle" || ![1, 2].includes(head.version)) throw new Error("unsupported bundle version");
  let headLen = magic.length + 4 + jsonLen;
  headLen += (8 - (headLen % 8)) % 8;
  const section = (offset, bytes) => {
    if (!Number.isInteger(offset) || !Number.isInteger(bytes) || offset < 0 || bytes < 0 || headLen + offset + bytes > u8.length) {
      throw new Error("bundle is truncated or its layout is invalid");
    }
    return u8.subarray(headLen + offset, headLen + offset + bytes);
  };
  const collections = {};
  for (const [name, { header, arrays }] of Object.entries(head.layout || {})) {
    const parts = {};
    for (const [arr, { offset, bytes }] of Object.entries(arrays)) {
      const T = TYPED[arr];
      if (!T || bytes % T.BYTES_PER_ELEMENT) throw new Error(`bundle: bad array ${arr}`);
      const copy = section(offset, bytes).slice();
      parts[arr] = new T(copy.buffer, 0, bytes / T.BYTES_PER_ELEMENT);
    }
    collections[name] = SparseVectorStore.fromParts({ header, arrays: parts }); // validates
  }
  let docs = head.docs || {};
  if (head.version >= 2) {
    docs = {};
    const dec = new TextDecoder();
    for (const [name, { offset, bytes }] of Object.entries(head.docs_layout || {})) {
      const b = section(offset, bytes), list = [];
      let i = 0;
      while (i < b.length) {
        let j = b.indexOf(10, i);
        if (j < 0) j = b.length;
        if (j > i) list.push(JSON.parse(dec.decode(b.subarray(i, j))));
        i = j + 1;
      }
      docs[name] = list;
    }
  }
  return { meta: head.meta || {}, collections, docs };
}

// ---- imported bundle metadata ---------------------------------------------
// A .fpvdb file can come from anyone. Its vectors and documents are checked by
// decodeBundle; the two metadata objects below are rebuilt from known fields
// only, so nothing unexpected (prototype keys, strings where the charts expect
// numbers, huge timestamps) reaches the UI.
const finite = (v) => typeof v === "number" && Number.isFinite(v);
const plainObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const numOrNull = (v) => (finite(v) ? v : null);
const BAD_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/** Baseline info from a bundle: timestamps, mode, fingerprint order and a flat source summary. */
export function cleanBaselineInfo(info) {
  const out = {};
  if (!plainObj(info)) return out;
  for (const k of ["built_at", "learned_at", "from", "to", "added"]) if (finite(info[k])) out[k] = info[k];
  if (info.mode === "replace" || info.mode === "append") out.mode = info.mode;
  if (info.fingerprints === "in-order") out.fingerprints = "in-order";
  if (Array.isArray(info.readers)) out.readers = [...new Set(info.readers.filter((r) => r === "tstats" || r === "events"))].sort();
  if (Array.isArray(info.sourceIps)) {
    const { hosts } = parseHosts(info.sourceIps.filter((h) => typeof h === "string").slice(0, 10000));
    if (hosts.length) out.sourceIps = hosts;
  }
  if (plainObj(info.source)) {
    const src = [];
    for (const [k, v] of Object.entries(info.source)) {
      if (BAD_KEYS.has(k) || !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k)) continue;
      if (typeof v === "string") src.push([k, v.slice(0, 4096)]);
      else if (finite(v) || typeof v === "boolean") src.push([k, v]);
      else if (Array.isArray(v) && v.every((x) => typeof x === "string")) src.push([k, v.slice(0, 1000).map((x) => x.slice(0, 1024))]);
    }
    out.source = Object.fromEntries(src);
  }
  return out;
}

function cleanHist(h) {
  if (!plainObj(h) || !finite(h.lo) || !finite(h.hi) || h.hi < h.lo || !Array.isArray(h.counts) || h.counts.length > 10000) return null;
  if (!h.counts.every((c) => Number.isInteger(c) && c >= 0)) return null;
  return { lo: h.lo, hi: h.hi, counts: h.counts.slice() };
}

function numMap(m) {
  const out = [];
  if (plainObj(m)) for (const [k, v] of Object.entries(m)) if (/^[0-9.]{1,8}$/.test(k) && finite(v)) out.push([k, v]);
  return Object.fromEntries(out);
}

/** A tuning result from a bundle, or null when its histograms are unusable. */
export function cleanTune(t) {
  if (!plainObj(t)) return null;
  const loo_hist = cleanHist(t.loo_hist), cross_hist = cleanHist(t.cross_hist);
  if (!loo_hist || !cross_hist) return null;
  const thr = (v) => (finite(v) && v >= -1 && v <= 1 ? v : null);
  const p = plainObj(t.params) ? t.params : {};
  return {
    at: numOrNull(t.at), baseline_sessions: numOrNull(t.baseline_sessions), sampled: numOrNull(t.sampled),
    loo_nn: numMap(t.loo_nn), cross_host_nn: numMap(t.cross_host_nn),
    suggested_outlier_threshold: thr(t.suggested_outlier_threshold), suggested_cluster_threshold: thr(t.suggested_cluster_threshold),
    loo_hist, cross_hist,
    params: { outlierPct: finite(p.outlierPct) ? p.outlierPct : 0.5, margin: finite(p.margin) ? p.margin : 0.02 },
  };
}
