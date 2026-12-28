// The Settings page's form (views/settings.jsx): its detection fields, and the checks a save runs before it asks the engine,
// worded with the labels the form shows. The engine (config.js) words its own refusals with the config keys, as the CLI
// does; the page shows the labels instead and marks the refused fields.
import { makeConfig, keyProblems, crossProblems, parseApprovedSources, parseAssetRoles, formatApprovedSources, formatAssetRoles,
  parseIntelList, parseIntelIgnore, formatIntelList, formatIntelIgnore } from "../engine/config.js";
import { internalNet } from "../engine/net.js";
import { BLOCKED_HELP, SESSION_CAP_HELP, SESSION_CAP_OPTIONS, RARE_PEER_HELP, AUTH_REPEAT_HELP, CAP_OUTLIER_HELP, capName,
  INTEL_MIN_WEIGHT_HELP, INTEL_CONTACTS_HELP } from "./triage.js";
import { sameNumber, followStored } from "./drafts.js";
import { validateSource, DEFAULT_DATA_MODEL } from "../splunk/spl.js";
import { fmtNum } from "./format.js";

// [key, label, help, type, {min, max, step}]; type "optional" is a number that may be left empty (null)
export const GROUPS = [
  ["Sessions (the \"post-logon\" window)", "Changing these changes what a session is: rebuild the baseline afterwards.", [
    ["idle_gap", "Idle gap (s)", "Silence that ends one activity session and lets the next one start.", "number", { min: 60, step: 60 }],
    ["window", "Window (s)", "How much of each session is fingerprinted, from its first flow. 0 = whole session.", "number", { min: 0, step: 60 }],
    ["session_cap", "Session cap", SESSION_CAP_HELP, "select", { numeric: true, options: SESSION_CAP_OPTIONS }],
    ["min_flows", "Minimum flows", "Shorter sessions are skipped.", "number", { min: 1 }],
    ["sources", "Sources", "Which source IPs get sessions. A source IP list on the Data & baseline tab replaces this for that search.", "select", { options: [["internal", "internal only"], ["all", "all"]] }],
  ]],
  ["Key signals", "The signals named in the fingerprint text. Attack-type signals drive the attack assessment; the others describe execution and context.", [
    ["min_history", "Minimum history", "Sessions a source IP needs before novelty signals other than rare external peers fire.", "number", { min: 0 }],
    ["rare_peer_max_sources", "Rare peer limit (source IPs)", RARE_PEER_HELP, "number", { min: 0 }],
    ["burst_window", "Burst window (s)", "Window for machine-speed fan-out.", "number", { min: 1 }],
    ["burst_distinct", "Burst distinct peers", "Distinct internal destination IPs inside the burst window.", "number", { min: 2 }],
    ["sweep_hosts", "Sweep hosts", "Hosts on one service that make a horizontal sweep.", "number", { min: 2 }],
    ["vscan_ports", "Scan ports", "Services (port/protocol, any protocol) on one host that make a vertical scan.", "number", { min: 2 }],
    ["lateral_hosts", "Lateral hosts", "Internal hosts the firewall permitted admin-port connections to (also the count for blocked admin-port attempts).", "number", { min: 1 }],
    ["deny_ratio", "Blocked share", `Share of flows blocked, counted on edges no other signal explains, from 10 flows. ${BLOCKED_HELP}`, "number", { min: 0, max: 1, step: 0.01 }],
    ["beacon_min_flows", "Beacon min flows", "Flows to one peer before periodicity is judged.", "number", { min: 3 }],
    ["beacon_max_cv", "Beacon max CV", "Coefficient of variation of inter-arrival times.", "number", { min: 0, max: 1, step: 0.01 }],
    ["upload_bytes", "Upload bytes", "Bytes sent to one peer.", "number", { min: 0, step: 1000000 }],
    ["upload_ratio", "Upload ratio", "Sent / received.", "number", { min: 1, step: 0.5 }],
    ["retry_min_flows", "Retry flows", "Fully blocked flows on one destination and service that make repeated blocked attempts.", "number", { min: 2 }],
    ["auth_repeat_flows", "Authentication repeats", AUTH_REPEAT_HELP, "number", { min: 2 }],
    ["broad_hosts", "Broad discovery hosts", "Internal hosts that each get several services, for broad discovery.", "number", { min: 2 }],
    ["broad_services", "Broad discovery services", "Services per host that count towards broad discovery.", "number", { min: 2 }],
    ["min_timing_intervals", "Minimum timing intervals", "Intervals a connection needs before its timing regularity is used.", "number", { min: 2 }],
  ]],
  ["Detection", "Takes effect on the next run (or re-score the last one).", [
    ["outlier_threshold", "OUTLIER threshold", "Nearest baseline similarity below this = OUTLIER.", "number", { min: -1, max: 1, step: 0.005 }],
    ["cap_outlier_threshold", "Cap-boundary OUTLIER threshold", CAP_OUTLIER_HELP, "optional", { min: -1, max: 1, step: 0.005, needsCap: true }],
    ["cluster_threshold", "CLUSTER threshold", "Similarity at or above this links sessions from different source IPs.", "number", { min: 0, max: 1, step: 0.001 }],
    ["cluster_min_hosts", "CLUSTER min source IPs", "Distinct source IPs a cluster needs.", "number", { min: 2 }],
    ["cluster_require_signals", "CLUSTER needs signals", "Only sessions with a severity ≥ 2 signal can cluster (keeps routine jobs out).", "checkbox", {}],
  ]],
];

// The Campaigns card (spec 2.11): [key, label, help, type, {min, max, step, setting}]; setting: an engine setting, not a config key
export const CAMPAIGN_FIELDS = [
  ["campaignHistory", "Keep a campaign history in this browser", "Flagged sessions of each analysis are kept for linking across days "
    + "(no aggregates, no edges). Not carried in baseline bundles.", "checkbox", { setting: true }],
  ["campaign_history_days", "Days of history", "Counted in data time: back from the newest data analysed, not today's date.", "number", { min: 1, max: 365, step: 1 }],
  ["campaign_similarity", "Link similar sessions", "Two flagged sessions that share a pattern, on the same baseline, are linked when their "
    + "cosine similarity is at least this. Exact links (same CLUSTER, shared address, same source IP and pattern) do not depend on it.",
  "number", { min: 0, max: 1, step: 0.01 }],
];
/**
 * Clear campaign history…'s question (Settings and the Campaigns tab), from the campaigns RPC's history numbers (the stored
 * history's, also while the history is off: it deletes them all the same); a history a newer version wrote cannot be counted.
 */
export function clearHistoryQuestion(h) {
  if (h?.newer) return "Delete the campaign history kept in this browser? A newer FortiPrint version wrote it, so its days and sessions cannot be counted here.";
  const d = h?.days || 0, n = h?.sessions || 0;
  return `Delete the campaign history kept in this browser (${fmtNum(d)} day${d === 1 ? "" : "s"}, ${fmtNum(n)} session${n === 1 ? "" : "s"})?`;
}
/** The Campaigns card's config keys (numbers), as the form's detection fields are read and saved. */
export const CAMPAIGN_CFG_KEYS = CAMPAIGN_FIELDS.filter(([, , , , o]) => !o.setting).map(([k]) => k);

// The Threat intelligence card (spec 2.11; the Splunk lookup is planned for 0.5.2): its checkbox and number fields, as CAMPAIGN_FIELDS. The
// built-in table's checkbox has the table's own text (views/settings.jsx), and the two lists are text areas (intel_list,
// intel_ignore). Search all traffic of a Splunk load is a setting (only Splunk loads read it: a file load always matches
// every parsed flow)
export const INTEL_FIELDS = [
  ["intel_builtin", "CISA ARTEX IP indicators (built-in)", "", "checkbox", {}],
  ["intel_min_weight", "Minimum weight", INTEL_MIN_WEIGHT_HELP, "number", { min: 0, max: 100, step: 1 }],
  ["intelContacts", "Search all traffic of a Splunk load for listed addresses", INTEL_CONTACTS_HELP, "checkbox", { setting: true }],
];
/** The Threat intelligence card's config keys of INTEL_FIELDS (the two lists are read from their text areas). */
export const INTEL_CFG_KEYS = INTEL_FIELDS.filter(([, , , , o]) => !o.setting).map(([k]) => k);

/** Every field the form shows, by key, with the label it shows (the Data source card's and the lists' fields included). */
export const FIELD_LABEL = Object.freeze({
  sliceEvents: "Events per Splunk search job",
  internal_nets: "Internal networks",
  ...Object.fromEntries(GROUPS.flatMap(([, , fields]) => fields.map(([k, label]) => [k, label]))),
  approved_sources: "Approved sources",
  asset_roles: "Asset roles",
  // (the labels the engine's list texts start with: "Your indicators, line 3: …", "Ignore, line 2: …")
  intel_builtin: INTEL_FIELDS[0][1], intel_list: "Your indicators", intel_ignore: "Ignore", intel_min_weight: INTEL_FIELDS[1][1],
  intelContacts: INTEL_FIELDS[2][1],
  ...Object.fromEntries(CAMPAIGN_FIELDS.map(([k, label]) => [k, label])),
});

/** The config fields of the form's values ({key: value}): the detection fields' and the Campaigns card's numbers. */
export const formCfg = (values) => Object.fromEntries([...GROUPS.flatMap(([, , fields]) => fields.map(([k]) => k)), ...CAMPAIGN_CFG_KEYS, ...INTEL_CFG_KEYS]
  .map((k) => [k, values[k]]));
const ORDER = Object.keys(FIELD_LABEL);
const blank = (v) => String(v ?? "").trim() === "";

/**
 * A problem's text as the form shows it: the config key it starts with becomes the field's label, and a range without an
 * upper end reads "of at least N" (the engine's "between N and ∞").
 */
export function labelled(key, text) {
  const label = FIELD_LABEL[key];
  if (!label || !text.startsWith(`${key} `)) return text;
  return `${label}${text.slice(key.length)}`.replace(/ between (-?[0-9.]+) and \u221e/, " of at least $1"); // \u221e: "∞" (the bundle stays ASCII)
}

// {key, text, note}: note is the short line beside the field (the text without the field's label, capitalised)
function problem(key, text) {
  const label = FIELD_LABEL[key];
  let note = text;
  if (label && text.startsWith(`${label} `)) note = text.slice(label.length + 1);
  else if (label && text.startsWith(`${label}, `)) note = text.slice(label.length + 2);
  else if (label && text.startsWith(`${label}: `)) note = text.slice(label.length + 2);
  return { key, text, note: note.charAt(0).toUpperCase() + note.slice(1) };
}

/**
 * The form's values checked as a save checks them. form: { cfg (the fields' values: text from the inputs, or the stored
 * values), nets, sliceEvents, approved, roles }; base: the stored config. Returns { problems: [{key, text, note}] in the
 * form's order, cfg: the config to save (the detection fields, internal_nets and the two lists), slice }. A number left
 * empty is a problem (Number("") would save 0); an empty optional number saves null. The engine's own checks run on the
 * result, so a save the engine would refuse is refused here first, with the field's label.
 */
export function checkSettingsForm({ cfg = {}, nets = "", sliceEvents, approved = "", roles = "", intelList, intelIgnore }, base = {}) {
  const problems = [];
  const out = {};
  for (const [, , fields] of [...GROUPS, [null, null, [...CAMPAIGN_FIELDS, ...INTEL_FIELDS].filter(([, , , , o]) => !o.setting)]]) {
    for (const [k, label, , type, o] of fields) {
      const v = cfg[k];
      // (a form given only some fields, a test's: the others keep the stored values)
      if (v === undefined && (CAMPAIGN_CFG_KEYS.includes(k) || INTEL_CFG_KEYS.includes(k))) { out[k] = base[k]; continue; }
      if (type === "optional") out[k] = blank(v) ? null : Number(v);
      else if (type === "number" || o?.numeric) {
        if (blank(v)) { problems.push(problem(k, `${label} must be filled in`)); out[k] = base[k]; } else out[k] = Number(v);
      } else out[k] = v;
    }
  }
  const internal = String(nets ?? "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  // the engine's rule (internalNet), and the form also wants the range's length written out
  const bad = internal.filter((c) => !c.includes("/") || !internalNet(c));
  if (bad.length) problems.push(problem("internal_nets", `Internal networks: not a CIDR range: ${bad.join(", ")}`));
  out.internal_nets = internal;
  const slice = blank(sliceEvents) ? NaN : Number(sliceEvents);
  if (!Number.isFinite(slice) || slice < 100000) {
    problems.push(problem("sliceEvents", `Events per Splunk search job must be at least 100,000${blank(sliceEvents) ? "" : ` (got ${sliceEvents})`}`));
  }
  const ap = parseApprovedSources(approved), ar = parseAssetRoles(roles);
  for (const [k, errs] of [["approved_sources", ap.errors], ["asset_roles", ar.errors]]) {
    if (errs.length) problems.push(problem(k, errs.length > 1 ? `${errs[0]} (and ${errs.length - 1} more)` : errs[0]));
  }
  out.approved_sources = ap.entries;
  out.asset_roles = ar.entries;
  // the threat-intel lists (spec 2.11), with the engine's texts ("Your indicators, line 3: …"); a form without them (a test's)
  // keeps the stored lists
  for (const [k, text, parse] of [["intel_list", intelList, parseIntelList], ["intel_ignore", intelIgnore, parseIntelIgnore]]) {
    if (text === undefined) { if (base[k] !== undefined) out[k] = base[k]; continue; }
    const r = parse(text);
    if (r.errors.length) problems.push(problem(k, r.errors.length > 1 ? `${r.errors[0]} (and ${r.errors.length - 1} more)` : r.errors[0]));
    out[k] = r.errors.length ? (base[k] ?? []) : r.entries;
  }
  // the engine's checks (rpc_setConfig), on what it would store: the fields already refused above are not reported twice
  const next = makeConfig({ ...base, ...out });
  const seen = new Set(problems.map((p) => p.key));
  for (const p of keyProblems(next)) {
    if (!seen.has(p.key)) { seen.add(p.key); problems.push(problem(p.key, labelled(p.key, p.text))); }
  }
  // the session cap against the window, once both are valid on their own
  if (!seen.has("session_cap") && !seen.has("window")) problems.push(...capProblems(next));
  problems.sort((a, b) => ORDER.indexOf(a.key) - ORDER.indexOf(b.key));
  return { problems, cfg: out, slice };
}

/**
 * The engine's check of the session cap against the window (config.js crossProblems), in the form's words. A cap shorter
 * than the window marks both fields, with one text for the toast and each field's side in its note; a cap the form does
 * not offer (set with the CLI and imported) that does not divide 24 hours or is under 15 minutes marks the cap.
 */
function capProblems(cfg) {
  if (!crossProblems(cfg).length) return [];
  const cap = cfg.session_cap, name = capName(cap);
  if (86400 % cap === 0 && cap >= 900) {
    const text = `The window (${cfg.window} s) is longer than the session cap (${name}): shorten the window, or choose a longer cap or off`;
    return [{ key: "window", text, note: `Longer than the session cap (${name})` },
            { key: "session_cap", text, note: `Shorter than the window (${cfg.window} s)` }];
  }
  return [problem("session_cap", `Session cap must be off, or divide 24 hours evenly and be at least 15 minutes (got ${name})`)];
}

/** The toast for a refused save: the first three problems, then how many more (a text two fields share is said once). */
export function refusedText(problems) {
  const t = [...new Set(problems.map((p) => p.text))];
  return `Settings not saved: ${t.length > 3 ? `${t.slice(0, 3).join("; ")}; and ${t.length - 3} more` : t.join("; ")}`;
}

// the same value, whatever the order of an object's keys
const canonical = (v) => (Array.isArray(v) ? v.map(canonical) : v && typeof v === "object"
  ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])])) : v);

/**
 * The entries of `values` that differ from `base`, the stored values the form was filled with: a save sends only what was
 * changed on the page, and the engine changes only the keys it is given, so a save made in another browser tab since the
 * form was filled keeps its other values.
 */
export function changedOnly(values, base = {}) {
  return Object.fromEntries(Object.entries(values).filter(([k, v]) => JSON.stringify(canonical(v)) !== JSON.stringify(canonical(base?.[k]))));
}

/**
 * An error the engine's setConfig threw, for the page: "Invalid settings: k must …; …" with each key replaced by its
 * field's label, and the keys it names (to mark their fields). Other errors are kept as they are.
 */
export function engineRefusal(message) {
  const m = String(message ?? "");
  if (!m.startsWith("Invalid settings: ")) return { text: m, keys: [] };
  const keys = [];
  const parts = m.slice("Invalid settings: ".length).split("; ").map((part) => {
    const k = Object.keys(FIELD_LABEL).find((key) => part.startsWith(`${key} `));
    if (!k) return part;
    keys.push(k);
    return labelled(k, part);
  });
  return { text: parts.join("; "), keys };
}

// ---- the form's fields and another tab's save (drafts.js) ----

/** The data source fields of the settings as the form shows them (settings.source and the data model's). */
export function pickSource(st) {
  return { source: st.source || "raw", dataModel: st.dataModel || "Network_Traffic.All_Traffic",
           dmFilter: st.dmFilter ?? "`fortiprint_dm_filter`", dmSummariesOnly: !!st.dmSummariesOnly };
}

/** The engine's own checks on the data model fields (it refuses the save otherwise), worded for the page; only: one field. */
export function sourceErrors(x, only = null) {
  const v = { dataModel: String(x.dataModel ?? "").trim() || DEFAULT_DATA_MODEL, dmFilter: String(x.dmFilter ?? "").trim() };
  return validateSource(only ? { [only]: v[only] } : v).map((e) => e[0].toUpperCase() + e.slice(1));
}

/**
 * What Save settings does with the form's fields (values: {key: value} as the form holds them, settingsFields' keys; st:
 * the status, with the stored cfg and settings). Returns { problems: the fields the form's checks refuse ([{key, text,
 * note}], checkSettingsForm: Save marks them and stops), sourceErrors: the data source card's refusals (texts; Save stops
 * on them too), cfg and settings: what Save sends, only the values that differ from the stored ones }. A field the chosen
 * data source hides keeps its stored value, edited or not, rather than let an edit the user cannot see block (or silently
 * change) the save: the data model fields under raw events, the base search under the data model sources, and Accelerated
 * summaries only (shown for tstats alone) under data model events.
 */
export function settingsToSave(values, st) {
  const cfg = formCfg(values);
  const checked = checkSettingsForm({ cfg, nets: values.internal_nets, sliceEvents: values.sliceEvents, approved: values.approved_sources,
    roles: values.asset_roles, intelList: values.intel_list, intelIgnore: values.intel_ignore }, st.cfg);
  const raw = values.source === "raw", stored = pickSource(st.settings);
  const dm = raw ? stored : { source: values.source, dataModel: String(values.dataModel ?? "").trim() || DEFAULT_DATA_MODEL,
    dmFilter: String(values.dmFilter ?? "").trim(), dmSummariesOnly: values.source === "tstats" ? !!values.dmSummariesOnly : stored.dmSummariesOnly };
  return {
    problems: checked.problems, sourceErrors: raw ? [] : sourceErrors(dm),
    cfg: changedOnly(checked.cfg, st.cfg),
    settings: changedOnly({
      baseSearch: raw ? String(values.baseSearch ?? "").trim() || "`fortiprint_traffic`" : st.settings.baseSearch, sliceEvents: checked.slice,
      source: values.source, dataModel: dm.dataModel, dmFilter: dm.dmFilter, dmSummariesOnly: !!dm.dmSummariesOnly,
      // Keep a campaign history: on unless turned off (a stored record from before 0.5.0 has no such key, and reads as on)
      ...((values.campaignHistory !== false) === (st.settings.campaignHistory !== false) ? {} : { campaignHistory: values.campaignHistory !== false }),
      // Search all traffic of a Splunk load: on unless turned off (as Keep a campaign history)
      ...(values.intelContacts === undefined || (values.intelContacts !== false) === (st.settings.intelContacts !== false) ? {}
        : { intelContacts: values.intelContacts !== false }),
    }, st.settings),
  };
}

/**
 * The fields of a draft (drafts.js) edited on the page that Save would send or refuse, in the draft's order: the changes not
 * saved, as Save counts them. An edit Save drops (a field the chosen data source hides) or reads as the stored value (the
 * same networks with a blank line added, a base search with spaces around it) is not one. What marks the Settings tab
 * (app.jsx) and what the note about values saved elsewhere may list (views/settings.jsx). The draft is first brought up to
 * the stored values in `st`, as the page does when it shows the form again: app.jsx holds the draft of the Settings view's
 * last render, and a value saved since (in another browser tab) changes what Save would do, the data source chosen too.
 */
export function pendingFields(draft, st) {
  const d = followStored(draft, settingsFields(st.cfg, st.settings), SETTINGS_SAME);
  const keys = Object.keys(d.edited);
  if (!keys.length) return [];
  const s = settingsToSave(d.values, st);
  // (a field the form's checks refuse may be left out of what is sent, an emptied number; a data model field the data source
  // card refuses differs from the stored one, so it is in what is sent)
  const hit = new Set([...Object.keys(s.cfg), ...Object.keys(s.settings), ...s.problems.map((p) => p.key)]);
  return keys.filter((k) => hit.has(k));
}

/**
 * The form's fields ({key: value}) from the stored config and settings: the detection fields as stored, internal networks
 * one per line, the base search, events per job, the data source fields and the two annotation lists as text.
 */
export function settingsFields(cfg, settings) {
  const f = {};
  for (const [, , fields] of GROUPS) for (const [k] of fields) f[k] = cfg[k];
  return { ...f, internal_nets: (cfg.internal_nets || []).join("\n"), sliceEvents: settings.sliceEvents, baseSearch: settings.baseSearch,
           ...pickSource(settings), approved_sources: formatApprovedSources(cfg.approved_sources), asset_roles: formatAssetRoles(cfg.asset_roles),
           campaignHistory: settings.campaignHistory !== false, campaign_history_days: cfg.campaign_history_days, campaign_similarity: cfg.campaign_similarity,
           intel_builtin: cfg.intel_builtin !== false, intel_list: formatIntelList(cfg.intel_list), intel_ignore: formatIntelIgnore(cfg.intel_ignore),
           intel_min_weight: cfg.intel_min_weight, intelContacts: settings.intelContacts !== false };
}

/**
 * The form's comparisons by key (drafts.js): a number field holds the stored value when its text reads as the same number,
 * as Save reads it ("0.950" is the stored 0.95), so such a field is not edited and is never listed as saved with another value.
 */
export const SETTINGS_SAME = Object.freeze(Object.fromEntries([
  ...GROUPS.flatMap(([, , fields]) => fields.filter(([, , , type, o]) => type === "number" || type === "optional" || o?.numeric).map(([k]) => k)),
  "sliceEvents", ...CAMPAIGN_CFG_KEYS, "intel_min_weight",
].map((k) => [k, sameNumber])));

/** The labels of every field of the form, the data source card's included. */
export const FORM_LABEL = Object.freeze({ ...FIELD_LABEL, baseSearch: "Base search", source: "Read traffic from",
  dataModel: "Data model", dmFilter: "Filter", dmSummariesOnly: "Accelerated summaries only" });
const SOURCE_SHORT = { raw: "raw events", datamodel: "CIM data model events", tstats: "accelerated summaries (tstats)" };
const OPTIONS = Object.fromEntries(GROUPS.flatMap(([, , fields]) => fields.filter(([, , , , o]) => o?.options).map(([k, , , , o]) => [k, o.options])));

/** A stored value as the note about another tab's save shows it: on one line, cut after 60 characters. */
export function shownValue(key, v) {
  if (typeof v === "boolean") return v ? "on" : "off";
  if (v === null || v === undefined || String(v).trim() === "") return "empty";
  if (key === "source") return SOURCE_SHORT[v] || String(v);
  const opt = OPTIONS[key]?.find(([o]) => String(o) === String(v));
  if (opt) return opt[1];
  if (key === "session_cap") return capName(Number(v));
  const line = String(v).split("\n").map((x) => x.trim()).filter(Boolean).join("; ");
  return line.length > 60 ? `${line.slice(0, 59)}…` : line;
}

/** The id of the note below, which its Use the saved values button names (aria-describedby). */
export const SAVED_ELSEWHERE_ID = "fp-set-elsewhere";

/**
 * The note shown while fields edited on the page were stored with other values since: saved in another browser tab, or set
 * by an operation that ended meanwhile (a baseline import this tab started, an Apply). The page cannot tell which, so the
 * note names both. The edits are kept, and the saved values listed, so the user can save theirs or take the saved ones.
 * keys: those fields (drafts.js savedElsewhere), stored: the saved values by key.
 */
export function savedElsewhereNote(keys, stored) {
  const list = keys.map((k) => `${FORM_LABEL[k] || k} (saved: ${shownValue(k, stored[k])})`);
  return `The saved settings changed while you were editing (saved in another browser tab, or set by an operation such as a `
    + `baseline import). Your unsaved changes are kept; the saved values differ for ${list.join(", ")}. Save settings keeps `
    + `your values, Use the saved values takes the saved ones.`;
}

/**
 * The Settings tab's title while another tab is shown and the page's kept draft holds edits not saved (app.jsx marks the
 * tab with a dot): the edits are kept in this page until saved or reset, not across a reload.
 */
export const UNSAVED_SETTINGS = "Settings has changes you have not saved. They are kept until you save them or reset to the defaults (a reload drops them).";
