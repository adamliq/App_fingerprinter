// File formats the browser engine reads and writes:
//  * .npy (float32, C order)   - vectors.npy from a Python `fortiprint baseline` state dir
//  * .fpvdb bundle             - a portable snapshot of the browser baseline
//                                (config + host profiles + vector collection + docs)
//                                so analysts can share a baseline without a server.
import { SparseVectorStore, TYPED } from "../vdb/sparse.js";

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
  const data = new Float32Array(u8.slice(off, off + shape[0] * shape[1] * 4).buffer);
  return { shape, data };
}

const MAGIC = "FPVDB-BUNDLE\n";

/**
 * Encode {meta (JSON), collections: {name: SparseVectorStore}, docs: {name: [doc]}} to one ArrayBuffer:
 * MAGIC | u32 jsonLen | json | padding to 8 | typed arrays back to back (8-byte aligned)
 */
export function encodeBundle({ meta, collections, docs }) {
  const layout = {};
  const blobs = [];
  let off = 0;
  for (const [name, store] of Object.entries(collections)) {
    const { header, arrays } = store.toParts();
    layout[name] = { header, arrays: {} };
    for (const [arr, ta] of Object.entries(arrays)) {
      const len = ta.byteLength;
      layout[name].arrays[arr] = { offset: off, bytes: len };
      blobs.push(new Uint8Array(ta.buffer, ta.byteOffset, len));
      off += len;
      const pad = (8 - (off % 8)) % 8;
      if (pad) { blobs.push(new Uint8Array(pad)); off += pad; }
    }
  }
  const json = new TextEncoder().encode(JSON.stringify({ format: "fpvdb-bundle", version: 1, meta, layout, docs }));
  const magic = new TextEncoder().encode(MAGIC);
  let headLen = magic.length + 4 + json.length;
  const headPad = (8 - (headLen % 8)) % 8;
  headLen += headPad;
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
  for (let i = 0; i < magic.length; i++) if (u8[i] !== magic[i]) throw new Error("not a fortiprint .fpvdb bundle");
  const jsonLen = new DataView(u8.buffer, u8.byteOffset).getUint32(magic.length, true);
  const head = JSON.parse(new TextDecoder().decode(u8.slice(magic.length + 4, magic.length + 4 + jsonLen)));
  if (head.format !== "fpvdb-bundle" || head.version !== 1) throw new Error("unsupported bundle version");
  let headLen = magic.length + 4 + jsonLen;
  headLen += (8 - (headLen % 8)) % 8;
  const collections = {};
  for (const [name, { header, arrays }] of Object.entries(head.layout)) {
    const parts = {};
    for (const [arr, { offset, bytes }] of Object.entries(arrays)) {
      const copy = u8.slice(headLen + offset, headLen + offset + bytes);
      parts[arr] = new TYPED[arr](copy.buffer, 0, bytes / TYPED[arr].BYTES_PER_ELEMENT);
    }
    collections[name] = SparseVectorStore.fromParts({ header, arrays: parts });
  }
  return { meta: head.meta, collections, docs: head.docs || {} };
}
