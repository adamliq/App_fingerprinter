// Mirrors fortiprint/config.py. Keep the two in sync (tests/test_js_parity.py checks).
import { cidrEntry, internalNet, trimSpace } from "./net.js";
import { intelListProblem, ignoreProblem } from "./intel.js";

export const DEFAULT_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"];

export const ADMIN_PORTS = {
  "22/tcp": "SSH", "23/tcp": "Telnet", "135/tcp": "RPC", "139/tcp": "NetBIOS",
  "445/tcp": "SMB", "3389/tcp": "RDP", "5985/tcp": "WinRM", "5986/tcp": "WinRM-TLS",
  "5900/tcp": "VNC", "1433/tcp": "MSSQL", "3306/tcp": "MySQL", "5432/tcp": "Postgres",
  "389/tcp": "LDAP", "636/tcp": "LDAPS", "88/tcp": "Kerberos", "161/udp": "SNMP",
};

// Ports that usually carry authentication; as with ADMIN_PORTS, a port suggests a service, it does not establish it.
export const AUTH_SERVICES = {
  "22/tcp": "SSH", "3389/tcp": "RDP", "445/tcp": "SMB", "88/tcp": "Kerberos", "88/udp": "Kerberos",
  "389/tcp": "LDAP", "636/tcp": "LDAPS", "5985/tcp": "WinRM", "5986/tcp": "WinRM-TLS",
};

export const DEFAULT_CONFIG = Object.freeze({
  // sessionization (the "post-logon" analogue); session_cap starts a new session at each UTC multiple of it, for
  // activity that began at least the window before it (0 = off)
  idle_gap: 1800, window: 900, session_cap: 86400, min_flows: 5,
  internal_nets: DEFAULT_INTERNAL, sources: "internal",
  // key-signal thresholds
  min_history: 3, rare_peer_max_sources: 1,
  burst_window: 10, burst_distinct: 20,
  sweep_hosts: 15, vscan_ports: 15, lateral_hosts: 5,
  deny_ratio: 0.30, beacon_min_flows: 6, beacon_max_cv: 0.10,
  upload_bytes: 100_000_000, upload_ratio: 10,
  retry_min_flows: 6, auth_repeat_flows: 20, broad_hosts: 10, broad_services: 5, min_timing_intervals: 5,
  // detection
  outlier_threshold: 0.90, cluster_threshold: 0.97, // see config.py
  // OUTLIER threshold for cap-boundary sessions (capBoundary in detect.js); null: they use outlier_threshold
  cap_outlier_threshold: null,
  cluster_min_hosts: 3, cluster_require_signals: true, cluster_max_nn: 0.98,
  // annotations (never change signals or scores): [{cidr, purpose, owner, expires}], [{cidr, role}]
  approved_sources: Object.freeze([]), asset_roles: Object.freeze([]),
  // campaigns (display only; spec 3.14): two flagged sessions with a shared pattern link when their vectors' cosine
  // (6 decimals) is at least this; 0 = off
  campaign_similarity: 0.95,
  // campaign history (spec 3.15): flagged sessions kept this many UTC data days (counted from the newest one held)
  campaign_history_days: 30,
  // threat intel (spec 3.2; matched after detection, never flags): the built-in CISA ARTEX list; your indicators
  // [{entry, label, weight}]; ignored ones [{entry, reason, expires}] (shown greyed, never scored); typed and lookup entries
  // with a lower weight (none counts as 1) are not used; lookup rows older than this many days are not used (0 = no limit)
  intel_builtin: true, intel_list: Object.freeze([]), intel_ignore: Object.freeze([]), intel_min_weight: 1,
  intel_max_age_days: 0,
});

export function makeConfig(overrides = {}) {
  const cfg = { ...DEFAULT_CONFIG };
  // own keys only: "__proto__", "constructor" etc. in an imported bundle must not reach cfg
  for (const [k, v] of Object.entries(overrides || {})) if (Object.hasOwn(DEFAULT_CONFIG, k)) cfg[k] = v;
  return cfg;
}

// Allowed values for every numeric setting: [min, max, integer?]. A NaN or
// out-of-range value (e.g. an applied tune result on a one-host baseline, or
// a hand-edited bundle) would otherwise silently disable a detector.
const RULES = {
  idle_gap: [1, Infinity], window: [0, Infinity], min_flows: [1, Infinity, true], session_cap: [0, 86400, true],
  min_history: [0, Infinity, true], rare_peer_max_sources: [0, Infinity, true],
  burst_window: [0.001, Infinity], burst_distinct: [1, Infinity, true],
  sweep_hosts: [1, Infinity, true], vscan_ports: [1, Infinity, true], lateral_hosts: [1, Infinity, true],
  deny_ratio: [0, 1], beacon_min_flows: [2, Infinity, true], beacon_max_cv: [0, Infinity],
  upload_bytes: [0, Infinity], upload_ratio: [0, Infinity],
  retry_min_flows: [2, Infinity, true], auth_repeat_flows: [2, Infinity, true],
  broad_hosts: [2, Infinity, true], broad_services: [2, Infinity, true], min_timing_intervals: [2, Infinity, true],
  outlier_threshold: [-1, 1], cluster_threshold: [-1, 1], cluster_min_hosts: [2, Infinity, true],
  cluster_max_nn: [-1, 1],
  campaign_history_days: [1, 365, true],
  intel_min_weight: [0, 100, true], intel_max_age_days: [0, 3650, true],
};

/**
 * Problems with each setting on its own, as [{ key, text }] (empty when valid): the setting's key and a readable text that
 * starts with it (the Settings page swaps the key for the field's label).
 */
export function keyProblems(cfg) {
  const errs = [];
  for (const [k, [lo, hi, int]] of Object.entries(RULES)) {
    const v = cfg[k];
    if (typeof v !== "number" || !Number.isFinite(v) || v < lo || v > hi || (int && !Number.isInteger(v))) {
      errs.push({ key: k, text: `${k} must be ${int ? "a whole number" : "a number"} between ${lo} and ${hi === Infinity ? "∞" : hi} (got ${v})` });
    }
  }
  // each a CIDR range (or one address) that both engines read alike: NetClassifier refuses any other
  if (!Array.isArray(cfg.internal_nets) || cfg.internal_nets.some((n) => !internalNet(n))) errs.push({ key: "internal_nets", text: "internal_nets must be a list of CIDR strings" });
  if (!["internal", "all"].includes(cfg.sources)) errs.push({ key: "sources", text: 'sources must be "internal" or "all"' });
  if (typeof cfg.cluster_require_signals !== "boolean") errs.push({ key: "cluster_require_signals", text: "cluster_require_signals must be true or false" });
  // empty (null) or a threshold like outlier_threshold
  const co = cfg.cap_outlier_threshold;
  if (co !== null && (typeof co !== "number" || !Number.isFinite(co) || co < -1 || co > 1)) {
    errs.push({ key: "cap_outlier_threshold", text: `cap_outlier_threshold must be empty or a number between -1 and 1 (got ${co})` });
  }
  if (typeof cfg.intel_builtin !== "boolean") errs.push({ key: "intel_builtin", text: "intel_builtin must be true or false" });
  // 0 (off) or a cosine from 0.90 to 1
  const cs = cfg.campaign_similarity;
  if (typeof cs !== "number" || !Number.isFinite(cs) || !(cs === 0 || (cs >= 0.9 && cs <= 1))) {
    errs.push({ key: "campaign_similarity", text: `campaign_similarity must be 0 (off) or a number between 0.9 and 1 (got ${cs})` });
  }
  for (const k of Object.keys(LIST_RULES)) errs.push(...listProblems(k, cfg[k]).map((text) => ({ key: k, text })));
  return errs;
}

/** Problems with each setting on its own, as readable strings (empty when valid). */
export const validateKeys = (cfg) => keyProblems(cfg).map((p) => p.text);

// The annotation lists (Settings → Approved sources and asset roles): the most entries each may hold, and the longest texts.
export const LIST_LIMITS = Object.freeze({ approved_sources: 500, asset_roles: 2000, intel_list: 500, intel_ignore: 500 });
const TEXT_MAX = { purpose: 100, owner: 100, role: 60 };
const DAY = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
/** "YYYY-MM-DD" naming a real calendar day. */
const isDay = (s) => {
  if (typeof s !== "string" || !DAY.test(s)) return false;
  const [y, m, d] = s.split("-").map(Number);
  const t = new Date(Date.UTC(2000, m - 1, d));
  t.setUTCFullYear(y);
  return y >= 1 && t.getUTCFullYear() === y && t.getUTCMonth() === m - 1 && t.getUTCDate() === d;
};
const isText = (v) => typeof v === "string" && trimSpace(v) !== "";
const isEntry = (e) => e !== null && typeof e === "object" && !Array.isArray(e);
// lengths in code points (Unicode characters), as Python's len() counts them, not UTF-16 units
const chars = (s) => [...s].length;
// the reason for an unusable CIDR: the value itself only when it is a string, so both engines print the same
const notACidr = (c) => (typeof c === "string" ? `not a CIDR: ${c}` : "a CIDR string is required");
// why a stored entry is not usable, or "" (the same texts as Config.validate in config.py)
const LIST_RULES = {
  approved_sources: (e) => {
    if (!isEntry(e)) return "not an object";
    if (!cidrEntry(e.cidr)) return notACidr(e.cidr);
    if (!isText(e.purpose) || !isText(e.owner)) return "purpose and owner are required";
    if (chars(e.purpose) > TEXT_MAX.purpose || chars(e.owner) > TEXT_MAX.owner) return "purpose and owner can be at most 100 characters";
    if (e.expires !== undefined && e.expires !== "" && !isDay(e.expires)) return "expiry must be YYYY-MM-DD";
    return "";
  },
  asset_roles: (e) => {
    if (!isEntry(e)) return "not an object";
    if (!cidrEntry(e.cidr)) return notACidr(e.cidr);
    if (!isText(e.role)) return "a role is required";
    if (chars(e.role) > TEXT_MAX.role) return "a role can be at most 60 characters";
    return "";
  },
  // the threat-intel lists (spec 3.2.4; their rules and texts live with the entries in intel.js)
  intel_list: intelListProblem,
  intel_ignore: ignoreProblem,
};
function listProblems(k, v) {
  if (!Array.isArray(v)) return [`${k} must be a list`];
  const errs = [];
  if (v.length > LIST_LIMITS[k]) errs.push(`${k} can hold at most ${LIST_LIMITS[k]} entries (got ${v.length})`);
  const bad = [];
  v.forEach((e, i) => { const why = LIST_RULES[k](e); if (why) bad.push([i + 1, why]); });
  if (bad.length) {
    errs.push(`${k} entry ${bad[0][0]}: ${bad[0][1]}${bad.length > 1 ? ` (and ${bad.length - 1} more invalid ${bad.length === 2 ? "entry" : "entries"})` : ""}`);
  }
  return errs;
}

// Settings text (one entry per line; blank lines and lines starting with # are skipped) <-> the stored lists.
function parseLines(text, name, limit, entryOf) {
  const entries = [], errors = [];
  String(text ?? "").split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const r = entryOf(line);
    if (typeof r === "string") errors.push(`${name}, line ${i + 1}: ${r}`);
    else entries.push(r);
  });
  if (entries.length > limit) errors.push(`${name}: at most ${limit.toLocaleString("en-US")} entries (got ${entries.length.toLocaleString("en-US")})`);
  return { entries, errors };
}

/** "CIDR, purpose, owner, expiry" per line (expiry optional) -> { entries: [{cidr, purpose, owner, expires}], errors } */
export function parseApprovedSources(text) {
  return parseLines(text, "Approved sources", LIST_LIMITS.approved_sources, (line) => {
    const [cidr, purpose = "", owner = "", ...rest] = line.split(",").map((x) => x.trim());
    const expires = rest.join(", ");
    if (!cidrEntry(cidr)) return `not a CIDR: ${cidr}`;
    if (!purpose || !owner) return "purpose and owner are required";
    if (chars(purpose) > TEXT_MAX.purpose || chars(owner) > TEXT_MAX.owner) return "purpose and owner can be at most 100 characters";
    if (expires && !isDay(expires)) return "expiry must be YYYY-MM-DD";
    return { cidr, purpose, owner, expires };
  });
}

/** "CIDR, role" per line -> { entries: [{cidr, role}], errors } */
export function parseAssetRoles(text) {
  return parseLines(text, "Asset roles", LIST_LIMITS.asset_roles, (line) => {
    const i = line.indexOf(",");
    const cidr = (i < 0 ? line : line.slice(0, i)).trim(), role = i < 0 ? "" : line.slice(i + 1).trim();
    if (!cidrEntry(cidr)) return `not a CIDR: ${cidr}`;
    if (!role) return "a role is required";
    if (chars(role) > TEXT_MAX.role) return "a role can be at most 60 characters";
    return { cidr, role };
  });
}

/**
 * "address or CIDR range, label, weight" per line (label and weight optional; two parts: the second is the label, so a
 * weight alone is "203.0.113.7, , 80"; with more parts the last is the weight, so a label with a comma and no weight ends
 * with an empty weight: "203.0.113.7, feed a, b,") -> { entries: [{entry, label, weight}], errors } (spec 3.2.4).
 */
export function parseIntelList(text) {
  return parseLines(text, "Your indicators", LIST_LIMITS.intel_list, (line) => {
    const parts = line.split(",").map((x) => x.trim());
    const entry = parts[0];
    let label = "", weight = null;
    if (parts.length === 2) label = parts[1];
    else if (parts.length > 2) {
      label = parts.slice(1, -1).join(", ").trim();
      const w = parts[parts.length - 1];
      if (w !== "") {
        if (!/^[0-9]{1,3}$/.test(w) || Number(w) > 100) return "weight must be a whole number from 0 to 100";
        weight = Number(w);
      }
    }
    const e = { entry, label, weight };
    return intelListProblem(e) || e;
  });
}

/**
 * "address, CIDR range or built-in id, reason, expiry" per line (expiry optional: a last part that looks like a day is the
 * expiry, and an empty last part is no expiry, so a reason ending in a date or a comma is written with an empty expiry:
 * "203.0.113.7, ticket, 2026-01-01,") -> { entries: [{entry, reason, expires}], errors }
 */
export function parseIntelIgnore(text) {
  return parseLines(text, "Ignore", LIST_LIMITS.intel_ignore, (line) => {
    const parts = line.split(",").map((x) => x.trim());
    const entry = parts[0];
    const rest = parts.slice(1);
    let expires = "";
    if (rest.length > 1 && (DAY.test(rest[rest.length - 1]) || rest[rest.length - 1] === "")) expires = rest.pop();
    const e = { entry, reason: rest.join(", ").trim(), expires };
    return ignoreProblem(e) || e;
  });
}

// a label or reason on one line (the text holds one entry per line): line breaks become spaces
const oneLine = (s) => (typeof s === "string" ? s.replace(/[\r\n]+/g, " ") : "");
/**
 * The stored threat-intel lists as Settings text. parseIntelList / parseIntelIgnore read it back with the same entry,
 * weight and expiry; a label or reason reads back with each comma-separated part trimmed and line breaks as spaces.
 */
export const formatIntelList = (list) => (Array.isArray(list) ? list : []).map((e) => {
  const label = oneLine(e.label), w = e.weight === null || e.weight === undefined || e.weight === "" ? null : e.weight;
  if (w !== null) return `${e.entry}, ${label}, ${w}`;
  // a label with a comma and no weight keeps an empty weight part: its last part would read as the weight
  if (label.includes(",")) return `${e.entry}, ${label},`;
  return label ? `${e.entry}, ${label}` : e.entry;
}).join("\n");
export const formatIntelIgnore = (list) => (Array.isArray(list) ? list : []).map((e) => {
  const reason = oneLine(e.reason);
  if (e.expires) return `${e.entry}, ${reason}, ${e.expires}`;
  // a reason with a comma and no expiry keeps an empty expiry part when its last part would read as one (a day, or empty)
  const last = reason.slice(reason.lastIndexOf(",") + 1).trim();
  return reason.includes(",") && (DAY.test(last) || last === "") ? `${e.entry}, ${reason},` : `${e.entry}, ${reason}`;
}).join("\n");

/** The stored lists as Settings text, one entry per line (parseApprovedSources / parseAssetRoles read it back). */
export const formatApprovedSources = (list) => (Array.isArray(list) ? list : [])
  .map((e) => [e.cidr, e.purpose, e.owner, ...(e.expires ? [e.expires] : [])].join(", ")).join("\n");
export const formatAssetRoles = (list) => (Array.isArray(list) ? list : []).map((e) => `${e.cidr}, ${e.role}`).join("\n");

/** Problems between settings (the session cap against the window), as [{ key, text }] (keyProblems). */
export function crossProblems(cfg) {
  const v = cfg.session_cap;
  if (v !== 0 && (86400 % v !== 0 || v < 900 || (cfg.window > 0 && v < cfg.window))) {
    return [{ key: "session_cap", text: `session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got ${v})` }];
  }
  return [];
}

/** Problems between settings (the session cap against the window), as readable strings. */
export const validateCross = (cfg) => crossProblems(cfg).map((p) => p.text);

/** Problems with a config, as [{ key, text }] (empty when valid): validateConfig with the key each text is about. */
export const configProblems = (cfg) => [...keyProblems(cfg), ...crossProblems(cfg)];

/** Problems with a config, as readable strings (empty when valid). */
export function validateConfig(cfg) {
  return configProblems(cfg).map((p) => p.text);
}

/**
 * makeConfig, but any invalid stored value falls back to its default; a session cap that does
 * not fit the (kept) window is turned off. notes says what was changed beyond the per-key resets.
 */
export function sanitizeConfigWithNotes(overrides = {}) {
  const cfg = makeConfig(overrides);
  const notes = [];
  // each key on its own, against the defaults of the others: one bad value never resets another
  for (const k of Object.keys(DEFAULT_CONFIG)) {
    if (k in LIST_RULES) continue;
    if (validateKeys({ ...DEFAULT_CONFIG, [k]: cfg[k] }).length) {
      // the internal networks decide which source IPs get sessions: never replaced without a word
      if (k === "internal_nets") notes.push("internal_nets: the stored internal networks include one that is not a CIDR range, so the default ones are used (Settings → Internal networks).");
      cfg[k] = DEFAULT_CONFIG[k];
    }
  }
  // the annotation lists lose their invalid entries one by one, not the whole list
  for (const k of Object.keys(LIST_RULES)) {
    const v = Array.isArray(cfg[k]) ? cfg[k] : [];
    const kept = v.filter((e) => !LIST_RULES[k](e));
    const dropped = v.length - kept.length;
    if (dropped) notes.push(`${k}: ${dropped === 1 ? "1 invalid entry was" : `${dropped} invalid entries were`} dropped.`);
    if (kept.length > LIST_LIMITS[k]) notes.push(`${k}: only the first ${LIST_LIMITS[k]} entries were kept.`);
    cfg[k] = kept.slice(0, LIST_LIMITS[k]);
  }
  if (validateCross(cfg).length) {
    cfg.session_cap = 0;
    notes.push("Session cap turned off: it must divide 24 hours, be at least 15 minutes and at least the window.");
  }
  return { cfg, notes };
}

/** makeConfig, but any invalid stored value falls back to its default. */
export const sanitizeConfig = (overrides = {}) => sanitizeConfigWithNotes(overrides).cfg;

/**
 * The thresholds applying an auto-tune result sets: both outlier thresholds. cap_outlier_threshold is null (cap-boundary
 * sessions use outlier_threshold) when the result suggests none: too few such sessions, no session cap, or a result
 * from an older version.
 */
export const appliedThresholds = (t) => ({
  outlier_threshold: t.suggested_outlier_threshold,
  cap_outlier_threshold: typeof t.suggested_cap_outlier_threshold === "number" ? t.suggested_cap_outlier_threshold : null,
});
