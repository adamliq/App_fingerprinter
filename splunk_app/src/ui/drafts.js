// Form fields filled from stored values that the user edits: the Data tab's time ranges, source IP lists and learn box (the
// engine's settings, saved at each search and Analyse) and the Settings page's fields (saved by its Save button).
//
// A field the user has edited keeps what was typed until the stored value equals it (the value was used or saved, or the
// stored value typed back): a refresh, the late answer of an earlier operation or another tab's save never replaces it. A
// field the user has not edited follows the stored value. The inputs take each keystroke into the form's state (onInput):
// Preact writes the state's value into an input whose value differs from it at every re-render (a toast going, a refresh,
// a status patch), so a field that took its text only when it lost the focus (onChange) lost what was typed to a re-render
// that came first.
import { parseHosts } from "../splunk/spl.js";

/** Two values of a field are the same as an input shows them: 0.9 and "0.9", null and "", true and "true". */
export const sameValue = (a, b) => String(a ?? "") === String(b ?? "");
/**
 * Two values of a number field are the same when both read as the same number, as a save reads them (Number of the text):
 * "0.950" and 0.95, "4000000" and 4e6. Otherwise (an empty or unfinished field) as sameValue.
 */
export const sameNumber = (a, b) => {
  const x = String(a ?? "").trim(), y = String(b ?? "").trim();
  return x !== "" && y !== "" && Number.isFinite(Number(x)) && Number.isFinite(Number(y)) ? Number(x) === Number(y) : sameValue(a, b);
};
const sameFor = (same, k) => (typeof same === "function" ? same : same?.[k]) || sameValue;

/**
 * A form filled from stored values ({key: value}): values (what the fields hold), stored (the stored values they follow)
 * and edited ({key: {from}}: the fields the user changed, with the stored value each was changed from).
 */
export function draftOf(stored) {
  return { values: { ...stored }, stored: { ...stored }, edited: {} };
}

/** The user set field `key` to `value`: it is edited while the value differs from the stored one. */
export function editDraft(d, key, value, same) {
  const edited = { ...d.edited };
  if (sameFor(same, key)(value, d.stored[key])) delete edited[key];
  else edited[key] = d.edited[key] || { from: d.stored[key] };
  return { ...d, values: { ...d.values, [key]: value }, edited };
}

/**
 * The stored values now (a refresh, a status patch, a save): each field not edited takes its stored value; an edited field
 * keeps its value, and is no longer edited once the stored value equals it (it was used or saved). Returns d itself when
 * no stored value changed, so a state update with it changes nothing.
 */
export function followStored(d, stored, same) {
  const keys = Object.keys(stored);
  if (keys.every((k) => Object.hasOwn(d.stored, k) && sameFor(same, k)(stored[k], d.stored[k]))) return d;
  const values = { ...d.values }, edited = { ...d.edited };
  for (const k of keys) {
    // (a field not edited keeps its text while that is the stored value: a source IP list typed "10.1.2.3," is "10.1.2.3")
    if (!edited[k]) { if (!sameFor(same, k)(values[k], stored[k])) values[k] = stored[k]; }
    else if (sameFor(same, k)(values[k], stored[k])) delete edited[k];
  }
  return { values, stored: { ...stored }, edited };
}

/**
 * The edited fields whose stored value changed while they were edited, to another value than the user's (another tab
 * saved it, an import set it), in the form's order: what the Settings page tells the user about.
 */
export function savedElsewhere(d, same) {
  return Object.keys(d.stored).filter((k) => d.edited[k] && !sameFor(same, k)(d.stored[k], d.edited[k].from));
}

/** Fields `keys` take their stored values again (the user chose the saved ones). */
export function takeStored(d, keys) {
  const values = { ...d.values }, edited = { ...d.edited };
  for (const k of keys) { values[k] = d.stored[k]; delete edited[k]; }
  return { ...d, values, edited };
}

/**
 * appendLine (spec 3.15.5): line `text` added at the end of list field `field` of the Settings draft `d` (the draft kept
 * while another view is shown; null: none, so one is made from the stored fields `stored`), as if typed: the field is then
 * edited and the Settings tab shows its unsaved dot. The caller opens Settings with the field focused (Campaigns → Approve
 * a source…). Returns the new draft; nothing is saved.
 */
export function appendLine(d, stored, field, text, same) {
  const base = d ? followStored(d, stored, same) : draftOf(stored);
  const cur = String(base.values[field] ?? "").replace(/\s+$/, "");
  return editDraft(base, field, cur ? `${cur}\n${text}` : text, same);
}

// ---- the Data tab's fields ----

/** The Data tab's fields from the engine's settings: the time ranges, the source IP lists as typed (comma-separated), learn. */
export function dataFields(s = {}) {
  return {
    baselineEarliest: s.baselineEarliest ?? "", baselineLatest: s.baselineLatest ?? "",
    detectEarliest: s.detectEarliest ?? "", detectLatest: s.detectLatest ?? "",
    baselineSourceIps: (s.baselineSourceIps || []).join(", "), detectSourceIps: (s.detectSourceIps || []).join(", "),
    learn: !!s.learn,
  };
}

// a source IP list is the stored one when it names the same addresses and ranges in the same order, however it is typed
// (a search stores the list it parsed)
const sameHosts = (a, b) => {
  const x = parseHosts(String(a ?? "")), y = parseHosts(String(b ?? ""));
  return x.errors.length || y.errors.length ? sameValue(a, b) : x.hosts.join(",") === y.hosts.join(",");
};
export const DATA_SAME = Object.freeze({ baselineSourceIps: sameHosts, detectSourceIps: sameHosts });
