// The built-in indicator table (CISA Sigma rule 261455 r1 v1, TLP:CLEAR): 209 IP indicators, all low confidence, ids
// c261455:87 ... c261455:295. generated/intel_c261455.json is written by `python -m fortiprint.intel compile` from the
// vendored rule (rules/sigma/cisa/261455/) in the wp-r18-v1 text encoding: per string value (keys unchanged) ROT13 on
// letters, ROT5 on digits, "." and "~" swapped, then reversed by code point; its own inverse. It keeps public addresses
// out of the packaged files in plain text; it is not a security control. The digest is the sha256 of the plain table's
// canonical JSON, the same text as fortiprint/intel/compiled/c261455.py's TEXT.
//
// Imported only by src/worker/host.js (never by src/engine/index.js or the page), so the table is in engine.host.mjs only
// (tools/check_package.mjs checks where its digest appears). Listed addresses are matched, never contacted.
import WRAPPER from "./generated/intel_c261455.json" with { type: "json" };
import { sha256Hex, canonicalJson } from "./campaigns.js";

export const ENCODING = "wp-r18-v1";
export const BUILTIN_LABEL = "CISA ARTEX";

const UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", LO = "abcdefghijklmnopqrstuvwxyz", DG = "0123456789";
const FROM = `${UP}${LO}${DG}.~`;
const TO = `${UP.slice(13)}${UP.slice(0, 13)}${LO.slice(13)}${LO.slice(0, 13)}${DG.slice(5)}${DG.slice(0, 5)}~.`;
const R18 = new Map([...FROM].map((c, i) => [c, TO[i]]));

/** wp-r18-v1 of one string (its own inverse). */
export function r18(s) {
  return [...String(s)].map((c) => R18.get(c) ?? c).reverse().join("");
}

const walk = (o, f) => {
  if (typeof o === "string") return f(o);
  if (Array.isArray(o)) return o.map((x) => walk(x, f));
  if (o !== null && typeof o === "object") return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, walk(v, f)]));
  return o;
};

/**
 * The table of a wp-r18-v1 wrapper {encoding, prefix, digest, table} (keys sorted; the prefix comes from the wrapper).
 * Throws for another encoding, and when the decoded table's canonical JSON does not hash to the wrapper's digest.
 */
export function decodeTable(w) {
  if (w === null || typeof w !== "object" || w.encoding !== ENCODING) throw new Error(`unknown intel table encoding ${JSON.stringify(w?.encoding)}`);
  const t = { ...walk(w.table, r18), prefix: w.prefix };
  const sorted = Object.fromEntries(Object.keys(t).sort().map((k) => [k, t[k]]));
  if (sha256Hex(canonicalJson(sorted)) !== w.digest) throw new Error(`intel table ${w.prefix}: the decoded table does not hash to its digest`);
  return sorted;
}

const deepFreeze = (o) => {
  if (o !== null && typeof o === "object") { for (const v of Object.values(o)) deepFreeze(v); Object.freeze(o); }
  return o;
};
let cached = null;
/** The decoded built-in table (decoded and checked once; frozen). Throws when the bundled copy is damaged. */
export function builtinTable() {
  if (!cached) cached = deepFreeze(decodeTable(WRAPPER));
  return cached;
}

/** The table's digest (the sha256 of its canonical JSON) and tag "c261455@<digest12>". */
export const builtinDigest = () => WRAPPER.digest;
export const builtinTag = () => `${WRAPPER.prefix}@${WRAPPER.digest.slice(0, 12)}`;

/**
 * What a run records about the table it was scored with: {tag, prefix, digest, incident, tlp, retrieved, indicators,
 * shared} (counts), as fortiprint/intel/table.py table_info. {error} when the bundled copy cannot be decoded.
 */
export function builtinTableInfo() {
  let t;
  try { t = builtinTable(); } catch (e) { return { error: String(e?.message || e) }; }
  return { tag: builtinTag(), prefix: t.prefix, digest: WRAPPER.digest, incident: t.rule.incident, tlp: t.rule.tlp,
           retrieved: t.provenance.retrieved, indicators: t.indicators.length, shared: t.indicators.filter((i) => i.shared_egress).length };
}

/**
 * One exact entry per indicator, in id order, in the entry model both engines share (fortiprint/intel/table.py
 * builtin_entries gives the same JSON): {source "builtin", label "CISA ARTEX", key (the id), entry (the address), v,
 * kind "exact", weight null, confidence "low", shared (shared egress), description null}. Fresh objects.
 */
export function builtinEntries() {
  const t = builtinTable();
  return t.indicators.map((i) => ({ source: "builtin", label: BUILTIN_LABEL, key: i.id, entry: i.value, v: i.version, kind: "exact",
    weight: null, confidence: t.confidence, shared: i.shared_egress, description: null }));
}

/** The shared egress ranges (fortiprint/intel/egress.py, carried in the table): typed and lookup entries inside them are shared. */
export const egressRanges = () => [...builtinTable().egress];
