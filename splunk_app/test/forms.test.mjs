// The page's forms rendered (test/_dom.mjs): the draft hook itself (usedraft.js), the Settings page's note about values
// stored meanwhile, Save, Reset to defaults and Use the saved values, the disposition note's Clear, and the Vector DB tuning
// fields; then the page itself (app.jsx) with the engine of this version (src/worker/host.js, two browser tabs sharing one
// store as two tabs share IndexedDB): Settings edits kept while other tabs of the page are shown (also a key typed just
// before another tab is chosen), the Settings tab's mark and the note counting the form's fields as Save does, Analyse, the
// Data tab's kept fields, labels and notes from two tabs (also a label chosen in the frame before the note box takes the
// stored note), and the Anomalies score field; the page while the engine runs detection (its progress box and Cancel stay,
// the Network graph and Embedding map wait for it, other actions are refused with a word on why; the real views of those
// tabs rendered, detection held inside the engine) and the hook the views wait with (components.jsx useViewOp); and one
// source check, style.css's rules for the mark (test/_css.mjs) matched to the rendered tab. What a browser paints (the dot's
// pixels) is checked by npm run check:ui (tools/ui_dot_check.cjs), not here. Each test types and clicks as a user does and reads what the fields show, so a change to the hook or
// to the views' handlers that breaks them fails here, not only a change to the source text.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { newPage, loadUi, settle, microtasks, click, type, leave, toggle, choose, chooseFiles, byText, fieldIn, find, findAll, accessibleName, closePages,
         tabOrder, press } from "./_dom.mjs";
import { startWatchdog } from "./_watchdog.mjs";
import { makeConfig, parseApprovedSources, parseAssetRoles, parseIntelList, parseIntelIgnore } from "../src/engine/config.js";
import { dataFields, DATA_SAME, draftOf, editDraft, followStored, savedElsewhere, sameNumber } from "../src/ui/drafts.js";
import { settingsFields, SETTINGS_SAME, SAVED_ELSEWHERE_ID, savedElsewhereNote, UNSAVED_SETTINGS, FORM_LABEL } from "../src/ui/settingsform.js";
import { tuneParams, DISPOSITION_SHORT, REASON, NOT_FLAGGED_TITLE, ROUTINE_HELP, NOT_FLAGGED_SESSION, patternMeta, CATALOGUE, EVIDENCE_REASON,
         threatsLimits, THREATS_EMPTY, SOURCES_INTERNAL_NOTE, ADDRESSES_SUB, contactOnlyText, BASELINE_INTERNAL_NOTE, INTEL_LIST_HELP, INTEL_IGNORE_HELP,
         INTEL_LOOKUP_LATER, INTEL_CARD_SUB, INTEL_CONTACTS_HELP, INTEL_OFF_LINE, learnedNote, learnedListedNote } from "../src/ui/triage.js";
import { readFileSync } from "node:fs";
import { buildRawEventsSpl, buildPairEventsSpl } from "../src/splunk/spl.js";
import { splunkEnv } from "../src/ui/env.js";
import { PATTERNS } from "../src/engine/analyst.js";
import { placeLabels, LABEL_SIDES } from "../src/ui/graphlabels.js";
import { applyGraphFilter, GRAPH_FILTER_DEFAULT } from "../src/ui/graphfilter.js";
import { fmtTime } from "../src/ui/format.js";
import { EngineHost, patternIndex, patternLibrary, patternSessions, sessionEvidence } from "../src/worker/host.js";
import { QUICK_CALLS, busyText } from "../src/ui/busy.js";
import { VectorDB } from "../src/vdb/db.js";
import { MemoryBackend } from "../src/vdb/storage.js";
import { capAggs, aggAt } from "./_demo.mjs";
import { styleSheet, normColor } from "./_css.mjs";

// Each test's own time limit (node:test's { timeout }): well above its run time on the test machine (at most 7 s, the
// Settings form's each-field test, under npm test with the other test files running beside it; the others at most 3 s),
// so a test that waits for ever (a promise that never settles) fails by name, "test timed out after 30000ms", within half
// a minute (a minute for that one), and the file goes on with the next test. That holds because the watchdog's heartbeat
// keeps the event loop alive while a test runs: node:test's own timer does not, and with nothing else pending node:test
// would cancel the stuck test and every test after it at once, failing none by name. A test whose code never lets the
// event loop run cannot be timed so (node:test's timer never fires): see the watchdog below.
const LIMIT = { timeout: 30_000 }, LIMIT_SLOW = { timeout: 60_000 };
// The watchdog (test/_watchdog.mjs), which also registers the hooks that name each test to it: a test that keeps the event
// loop from running for 10 s has the pages unmounted under it, which ends its views' loops; node:test then fails it by
// name and goes on. If the loop still does not run 10 s later, or the file still runs 30 s after its last test, or after
// 10 minutes in all, the watchdog ends the file, naming the test on stderr. After each test, the pages it left rendered (a
// test that failed or timed out before its close) are unmounted (cleanup), so that nothing they started runs on into the
// next test or keeps the file running.
startWatchdog({ file: "test/forms.test.mjs", stop: () => closePages({ now: true }), cleanup: () => closePages() });

let ui, appUi, mapUi, pageUi, hookUi, overviewUi, graphUi, patternsUi, threatsUi;
before(async () => {
  ui = await loadUi({ "./usedraft.js": ["useDraft"], "./views/settings.jsx": ["SettingsView"], "./components.jsx": ["Disposition", "analystActions"],
    "./views/vdb.jsx": ["TuneCard"] });
  // the page itself, its chart views as placeholders; the embedding map with placeholder charts
  appUi = await loadUi({ "./app.jsx": ["App"] }, { app: true });
  mapUi = await loadUi({ "./views/map.jsx": ["MapView"] }, { charts: "stub" });
  // the page with the views that call the engine when opened as they are (Network graph, Embedding map, Vector DB,
  // Destinations, Threat IPs), with placeholder charts and no WebGL2
  pageUi = await loadUi({ "./app.jsx": ["App"] }, { app: true, charts: "stub", views: ["graph", "map", "vdb", "destinations", "threats"] });
  hookUi = await loadUi({ "./components.jsx": ["useViewOp", "DataTable", "Tile", "SessionPanel", "isEditable"], "./busy.js": ["busyError"] });
  // the page with its Overview as it is (placeholder charts), and with its Network graph on a renderer that records what
  // the view gives it (the charts module as it is: the graph reads the theme's colours from it)
  overviewUi = await loadUi({ "./app.jsx": ["App"] }, { app: true, charts: "stub", views: ["overview"] });
  graphUi = await loadUi({ "./app.jsx": ["App"] }, { app: true, views: ["graph"], sigma: "record" });
  // the page with its Patterns tab as it is (placeholder charts) and the Network graph's view (no WebGL2)
  patternsUi = await loadUi({ "./app.jsx": ["App"] }, { app: true, charts: "stub", views: ["patterns", "graph"] });
  // the page with its Threat IPs, Destinations, Overview and Patterns tabs as they are (placeholder charts)
  threatsUi = await loadUi({ "./app.jsx": ["App"] }, { app: true, charts: "stub", views: ["threats", "destinations", "overview", "patterns"] });
}, { timeout: 120_000 });

test("the test DOM's fields read keys and script writes as headless Chromium does", LIMIT, async () => {
  // the values below are what headless Chromium showed for the same keys and script writes
  const { document } = newPage();
  const field = (kind) => { const el = document.createElement(kind === "textarea" ? "textarea" : "input"); if (kind === "number") el.setAttribute("type", "number"); document.body.appendChild(el); return el; };
  const n = field("number");
  assert.deepEqual(await type(n, "0.05"), ["0", "0", "0.0", "0.05"]);
  assert.deepEqual(await type(n, "2.5"), ["2", "2", "2.5"]);
  assert.deepEqual(await type(n, "-"), [""]);
  assert.deepEqual(await type(n, "1e"), ["1", ""]);
  assert.deepEqual(await type(n, ".5"), ["", ".5"]);
  // a script write while the field has the focus, then a key
  const write = async (el, typed, v, key) => { await type(el, typed); el.value = v; const after = el.value; await type(el, key, { clear: false }); return [after, el.value]; };
  assert.deepEqual(await write(n, "2.", 2, "5"), ["2", "52"]); // the number it reads, another text shown: caret at the start
  assert.deepEqual(await write(n, "2.", "2", "5"), ["2", "52"]);
  assert.deepEqual(await write(n, "2.", "2.", "5"), ["", "5"]); // not a valid number: emptied
  assert.deepEqual(await write(n, "0.0", "0", "5"), ["0", "05"]); // another value: caret at the end
  assert.deepEqual(await write(n, "12", "34", "5"), ["34", "345"]);
  assert.deepEqual(await write(n, "12", "12", "5"), ["12", "125"]); // the same text: nothing changes
  assert.deepEqual(await write(n, "-", "0", "5"), ["0", "05"]);
  for (const [v, shown] of [["0.", ""], ["abc", ""], ["1e3", "1e3"], [" 5", ""], ["05", "05"]]) {
    n._text = ""; n.value = v;
    assert.equal(n.value, shown, v);
  }
  const t = field("text"), a = field("textarea");
  assert.deepEqual(await write(t, "ab", "xyz", "d"), ["xyz", "xyzd"]);
  assert.deepEqual(await write(t, "ab", "ab", "d"), ["ab", "abd"]);
  assert.deepEqual(await write(a, "ab", "xyz", "d"), ["xyz", "xyzd"]);
});

// the engine's settings as the status gives them (the Data tab's and the Settings page's parts)
const SETTINGS0 = { baselineEarliest: "-8d@d", baselineLatest: "-1d@d", detectEarliest: "-24h@h", detectLatest: "now",
  baselineSourceIps: [], detectSourceIps: [], learn: false, sliceEvents: 4000000, source: "raw", baseSearch: "`fortiprint_traffic`",
  dataModel: "Network_Traffic.All_Traffic", dmFilter: "`fortiprint_dm_filter`", dmSummariesOnly: false };
const CFG0 = makeConfig({ internal_nets: ["10.0.0.0/8"] });

test("form drafts (usedraft.js): a draft kept from an earlier visit comes back; Use the saved values and a refill take effect", LIMIT, async () => {
  const { h, render, useDraft } = ui;
  const { root } = newPage();
  let api = null;
  const Probe = ({ stored, same, initial }) => { api = useDraft(stored, same, initial); return null; };

  // the Data tab: Detect Earliest typed, the tab left (the view unmounted) with its draft kept, as app.jsx keeps it
  render(h(Probe, { stored: dataFields(SETTINGS0), same: DATA_SAME }), root);
  await settle();
  api.edit("detectEarliest", "-36h@h");
  await settle();
  const kept = api.draft;
  render(null, root);
  await settle();
  // meanwhile another tab searched up to midnight; back on the tab: the typed Earliest is there, the untouched Latest follows
  render(h(Probe, { stored: dataFields({ ...SETTINGS0, detectLatest: "@d" }), same: DATA_SAME, initial: kept }), root);
  await settle();
  assert.deepEqual([api.draft.values.detectEarliest, api.draft.values.detectLatest], ["-36h@h", "@d"]);
  assert.deepEqual(Object.keys(api.draft.edited), ["detectEarliest"]);
  // with no kept draft the form is filled from the stored values
  render(null, root);
  render(h(Probe, { stored: dataFields(SETTINGS0), same: DATA_SAME, initial: null }), root);
  await settle();
  assert.equal(api.draft.values.detectEarliest, "-24h@h");
  // a typed value used (stored as typed: a search saved it) is no longer edited, so it follows the stored value again: a
  // later search of another tab shows (the hook's state takes each stored value after the render, usedraft.js)
  api.edit("detectEarliest", "-36h@h");
  await settle();
  render(h(Probe, { stored: dataFields({ ...SETTINGS0, detectEarliest: "-36h@h" }), same: DATA_SAME }), root);
  await settle();
  assert.deepEqual(api.draft.edited, {});
  render(h(Probe, { stored: dataFields({ ...SETTINGS0, detectEarliest: "-48h@h" }), same: DATA_SAME }), root);
  await settle();
  assert.equal(api.draft.values.detectEarliest, "-48h@h");
  render(null, root);

  // Settings: two fields edited, then another tab saves CLUSTER 0.93
  const f0 = settingsFields(CFG0, SETTINGS0);
  render(h(Probe, { stored: f0, same: SETTINGS_SAME }), root);
  await settle();
  api.edit("cluster_threshold", "0.96");
  api.edit("min_flows", "7");
  await settle();
  const f1 = settingsFields(makeConfig({ ...CFG0, cluster_threshold: 0.93 }), SETTINGS0);
  render(h(Probe, { stored: f1, same: SETTINGS_SAME }), root);
  await settle();
  assert.deepEqual([api.draft.values.cluster_threshold, savedElsewhere(api.draft, SETTINGS_SAME)], ["0.96", ["cluster_threshold"]]);
  // take: that field takes the saved value; the other edit stays
  api.take(["cluster_threshold"]);
  await settle();
  assert.deepEqual([api.draft.values.cluster_threshold, api.draft.values.min_flows, Object.keys(api.draft.edited)], [0.93, "7", ["min_flows"]]);
  // reset: every field filled again (a save's result, the defaults), none edited
  api.reset(f1);
  await settle();
  assert.deepEqual([api.draft.values.min_flows, api.draft.values.cluster_threshold, api.draft.edited], [CFG0.min_flows, 0.93, {}]);
  render(null, root);
});

/**
 * The Settings page with a stand-in engine: setConfig and resetConfig store and return the status as the engine does (the
 * saved numbers, not the text typed). page.storedElsewhere(cfg, settings) is another tab's save (or an import) that the
 * page learns of by a status patch. Returns the page's root, the engine calls and toasts, and the fields by key.
 */
function settingsPage(cfg = CFG0, settings = SETTINGS0) {
  const { h, render, useState, Ctx, SettingsView } = ui;
  const { document, root } = newPage();
  globalThis.confirm = () => true;
  const page = { root, document, calls: [], toasts: [], status: { cfg, settings, tune: null, persistent: true } };
  const engine = {
    mode: "worker",
    async call(method, args) {
      page.calls.push({ method, args: structuredClone(args ?? null) });
      if (method === "setConfig") {
        page.status = { ...page.status, cfg: makeConfig({ ...page.status.cfg, ...args.cfg }), settings: { ...page.status.settings, ...args.settings } };
      } else if (method === "resetConfig") page.status = { ...page.status, cfg: makeConfig({}), settings: { ...SETTINGS0 } };
      return page.status;
    },
  };
  let setShown = null;
  const drafts = { current: {} }; // app.jsx's: the form's kept draft
  const Host = () => {
    const [status, setStatus] = useState(page.status);
    setShown = setStatus;
    // refuseBusy: no other operation runs (app.jsx's refuses an action while one does)
    const ctx = { engine, env: { inSplunk: false, staticBase: "/static" }, status, drafts, refuseBusy: () => false, toast: (m, level = "info") => page.toasts.push({ m, level }),
      setStatus: (s) => { page.status = s; setStatus(s); }, refresh: async () => { setStatus({ ...page.status }); return page.status; } };
    return h(Ctx.Provider, { value: ctx }, h(SettingsView));
  };
  render(h(Host), root);
  page.field = (k) => document.getElementById(`fp-set-${k}`);
  page.note = () => document.getElementById(SAVED_ELSEWHERE_ID);
  // rendered: false lets the page render the new values but not run its effects yet (a key typed in between)
  page.storedElsewhere = async (c = {}, s = {}, { rendered = true } = {}) => {
    page.status = { ...page.status, cfg: makeConfig({ ...page.status.cfg, ...c }), settings: { ...page.status.settings, ...s } };
    setShown(page.status);
    if (rendered) await settle(); else await microtasks();
  };
  page.button = (text) => byText(root, "button", text);
  page.close = () => render(null, root);
  return page;
}

test("Settings page: Save and Reset to defaults fill the form again; a number typed another way than stored is the stored one", LIMIT, async () => {
  const page = settingsPage();
  await settle();
  assert.equal(page.field("cluster_threshold").value, String(CFG0.cluster_threshold));
  // the user's own Save of "0.950": the engine stores 0.95, and the form shows what was saved, with no note
  await type(page.field("cluster_threshold"), "0.950");
  await click(page.button("Save settings"));
  assert.deepEqual(page.calls.at(-1), { method: "setConfig", args: { cfg: { cluster_threshold: 0.95 }, settings: {} } });
  assert.equal(page.field("cluster_threshold").value, "0.95");
  assert.ok(!page.note(), "no note");
  // Reset to defaults: every field shows the defaults, the edited ones too
  await type(page.field("min_flows"), "9");
  await type(page.field("cluster_threshold"), "0.9");
  await click(page.button("Reset to defaults"));
  assert.equal(page.calls.at(-1).method, "resetConfig");
  const defaults = makeConfig({});
  assert.deepEqual([page.field("min_flows").value, page.field("cluster_threshold").value], [String(defaults.min_flows), String(defaults.cluster_threshold)]);
  assert.ok(!page.note(), "no note");

  // another tab saves 0.95 while "0.950" is typed here: the same number, so not listed as a value that differs (it was
  // listed as "CLUSTER threshold (saved: 0.95)"); the field keeps the text typed, and a Save sends nothing for it
  await type(page.field("cluster_threshold"), "0.950");
  await type(page.field("min_flows"), "7");
  await page.storedElsewhere({ cluster_threshold: 0.95, min_flows: 8 });
  assert.equal(page.field("cluster_threshold").value, "0.950");
  assert.equal(page.note().textContent, savedElsewhereNote(["min_flows"], { min_flows: 8 }));
  assert.ok(!page.note().textContent.includes("CLUSTER"));
  await click(page.button("Save settings"));
  assert.deepEqual(page.calls.at(-1).args.cfg, { min_flows: 7 });
  // Events per Splunk search job too: "5e6" typed here and 5000000 saved in another tab are the same number, not listed
  await type(page.field("sliceEvents"), "5e6");
  await page.storedElsewhere({}, { sliceEvents: 5000000 });
  assert.ok(!page.note(), "no note");
  assert.equal(page.field("sliceEvents").value, "5e6");
  page.close();
  // the comparison itself: numbers as Save reads them, anything else as text
  assert.ok(sameNumber("0.950", 0.95) && sameNumber(" 4e6", 4000000) && sameNumber("", null) && !sameNumber("0.95", 0.951) && !sameNumber("", 0)
    && !sameNumber("0.", 1) && sameNumber("0.", 0));
  const d = followStored(editDraft(draftOf({ cluster_threshold: 0.93 }), "cluster_threshold", "0.950", SETTINGS_SAME), { cluster_threshold: 0.95 }, SETTINGS_SAME);
  assert.deepEqual([d.values.cluster_threshold, d.edited, savedElsewhere(d, SETTINGS_SAME)], ["0.950", {}, []]);
});

test("Settings page: the note about values stored meanwhile names no cause it cannot know; Use the saved values keeps the focus on the form", LIMIT, async () => {
  const page = settingsPage();
  await settle();
  // OUTLIER and Minimum flows edited while a baseline import this tab started ends (it stores OUTLIER 0.77): no other tab
  await type(page.field("outlier_threshold"), "0.88");
  await type(page.field("min_flows"), "6");
  await page.storedElsewhere({ outlier_threshold: 0.77 });
  const note = page.note();
  assert.equal(note.textContent, "The saved settings changed while you were editing (saved in another browser tab, or set by an operation "
    + "such as a baseline import). Your unsaved changes are kept; the saved values differ for OUTLIER threshold (saved: 0.77). Save "
    + "settings keeps your values, Use the saved values takes the saved ones.");
  assert.equal(note.getAttribute("role"), "status");
  assert.deepEqual([page.field("outlier_threshold").value, page.field("min_flows").value], ["0.88", "6"]);
  // the button names the note it acts on; pressed from the keyboard, the focus goes to the first field it changed (the note
  // and the button go; the focus fell back to the page's body)
  const use = page.button("Use the saved values");
  assert.equal(use.getAttribute("aria-describedby"), SAVED_ELSEWHERE_ID);
  use.focus();
  await click(use);
  assert.ok(!page.note() && !page.button("Use the saved values"), "the note and its button are gone");
  assert.equal(page.document.activeElement.id, "fp-set-outlier_threshold");
  assert.deepEqual([page.field("outlier_threshold").value, page.field("min_flows").value], ["0.77", "6"]);

  // a field the page does not show (the data model's, with raw events chosen) keeps its saved value at Save, so its edit is
  // not listed; shown again, it is listed, and Use the saved values moves the focus to it
  const src = page.field("source");
  await choose(src, "datamodel");
  await type(page.field("dataModel"), "My_Model.Traffic");
  await choose(page.field("source"), "raw");
  assert.ok(!page.field("dataModel"), "the data model field is hidden");
  await page.storedElsewhere({}, { dataModel: "Other.All_Traffic" });
  assert.ok(!page.note(), "a hidden field is not listed");
  await choose(page.field("source"), "datamodel");
  assert.ok(page.note().textContent.includes("Data model (saved: Other.All_Traffic)"));
  page.button("Use the saved values").focus();
  await click(page.button("Use the saved values"));
  assert.equal(page.document.activeElement.id, "fp-set-dataModel");
  assert.equal(page.field("dataModel").value, "Other.All_Traffic");
  page.close();
});

test("Settings page: a field typed right after the saved values changed, before the page's effects ran, is not listed as saved elsewhere", LIMIT, async () => {
  const page = settingsPage();
  await settle();
  // another tab saves Minimum flows 8; the page shows it, and the user types over it at once (the hook's state still holds
  // the older stored value until its effect runs: an edit starts from the stored values of the render the user saw)
  await page.storedElsewhere({ min_flows: 8 }, {}, { rendered: false });
  assert.equal(page.field("min_flows").value, "8");
  await type(page.field("min_flows"), "7", { settleEach: false });
  await settle();
  assert.equal(page.field("min_flows").value, "7");
  assert.ok(!page.note(), "not listed: 8 was shown when 7 was typed");
  await click(page.button("Save settings"));
  assert.deepEqual(page.calls.at(-1).args.cfg, { min_flows: 7 });
  page.close();
});

/** The session panel's disposition controls with a stand-in for analystActions: set resolves to `ok`; a clear that works
 * removes the stored entry, as refreshDispositions then shows; a label keeps the stored note when no note is sent, as the
 * engine does. */
function dispositionPanel(entry0, ok) {
  const { h, render, useState, Disposition } = ui;
  const { root } = newPage();
  const panel = { root, sets: [] };
  let setEntry = null;
  const actions = {
    async set(sid, label, note) {
      panel.sets.push([sid, label, note]);
      await settle(1);
      if (!ok()) return false;
      setEntry((prev) => (label === null ? null : { label, note: note ?? prev?.note ?? "", at: 1 }));
      return true;
    },
    accept() {}, undo() {},
  };
  const Host = () => {
    const [entry, set] = useState(entry0);
    setEntry = set;
    return h(Disposition, { sid: "10.1.1.5@20261224T101500Z", entry, accepted: null, actions, future: null });
  };
  render(h(Host), root);
  panel.note = () => find(root, (el) => el.localName === "textarea");
  panel.button = (text) => byText(root, "button", text);
  panel.close = () => render(null, root);
  return panel;
}

test("disposition note: Clear empties it once the clear is stored; a clear that fails keeps it, and the next label keeps the stored note", LIMIT, async () => {
  const saved = { label: "expected", note: "seen before: the backup job", at: 1 };
  let ok = true;
  // Clear works: the note box is emptied, also when its text was edited and not saved
  let panel = dispositionPanel(saved, () => ok);
  await settle();
  assert.equal(panel.note().value, "seen before: the backup job");
  await type(panel.note(), " (checked)", { clear: false });
  await click(panel.button("Clear"));
  assert.deepEqual(panel.sets.at(-1), ["10.1.1.5@20261224T101500Z", null, undefined]);
  await settle();
  assert.equal(panel.note().value, "");
  assert.equal(panel.button("Clear").disabled, true, "no disposition left to clear");
  panel.close();

  // Clear fails (the engine refused it; analystActions toasts the error): the label and the note are still stored, so the
  // box keeps the note and Save note stays disabled; choosing Unknown then keeps the stored note (it saved an empty one):
  // the box was not edited, so no note is sent
  ok = false;
  panel = dispositionPanel(saved, () => ok);
  await settle();
  await click(panel.button("Clear"));
  await settle();
  assert.equal(panel.note().value, "seen before: the backup job");
  assert.equal(panel.button("Save note").disabled, true);
  ok = true;
  await click(panel.button("Unknown"));
  assert.deepEqual(panel.sets.at(-1), ["10.1.1.5@20261224T101500Z", "unknown", undefined]);
  await settle();
  assert.equal(panel.note().value, "seen before: the backup job");
  panel.close();

  // a Clear whose write ends after another session was opened in the same panel leaves that session's note as it is
  {
    const { h, render, useState, Disposition } = ui;
    const { root } = newPage();
    let release = null;
    const entries = { s1: { label: "expected", note: "first note", at: 1 }, s2: { label: "unknown", note: "second note", at: 1 } };
    const actions = { async set(sid, label) { await new Promise((r) => { release = r; }); if (label === null) delete entries[sid]; return true; }, accept() {}, undo() {} };
    let show = null;
    const Host = () => { const [sid, setSid] = useState("s1"); show = setSid; return h(Disposition, { sid, entry: entries[sid] || null, accepted: null, actions, future: null }); };
    render(h(Host), root);
    await settle();
    const note = () => find(root, (el) => el.localName === "textarea");
    assert.equal(note().value, "first note");
    await click(byText(root, "button", "Clear"));
    show("s2");
    await settle();
    assert.equal(note().value, "second note");
    release(true);
    await settle();
    assert.equal(note().value, "second note");
    render(null, root);
  }

  // analystActions.set says whether the engine stored it; a refused write is toasted, a failed read back too
  const toasts = [];
  let refreshed = 0;
  const mk = (call, refreshDispositions = async () => { refreshed++; }) => ui.analystActions({ engine: { call }, toast: (m, l) => toasts.push([m, l]), refreshDispositions });
  assert.equal(await mk(async () => ({})).set("s", null), true);
  assert.equal(refreshed, 1);
  assert.equal(await mk(async () => { throw new Error("storage is full"); }).set("s", null), false);
  assert.equal(await mk(async () => ({}), async () => { throw new Error("read failed"); }).set("s", "unknown", ""), true);
  assert.deepEqual(toasts, [["storage is full", "error"], ["read failed", "error"]]);
});

test("Vector DB tuning: Outlier percentile and Margin keep a decimal point while typed; Run tuning sends the numbers typed or says why not", LIMIT, async () => {
  const { h, render, Ctx, TuneCard } = ui;
  const { root } = newPage();
  const ops = [], toasts = [];
  const status = { tune: null, baseline: { sessions: 120 }, cfg: { outlier_threshold: 0.9, cluster_threshold: 0.97 } };
  const ctx = { status, runOp: async (name, args) => { ops.push([name, args]); return {}; }, engine: { call: async () => ({}) }, refresh: async () => status,
    toast: (m, level) => toasts.push([m, level]), theme: "light" };
  render(h(Ctx.Provider, { value: ctx }, h(TuneCard)), root);
  await settle();
  const margin = fieldIn(root, "Margin"), pct = fieldIn(root, "Outlier percentile");
  assert.deepEqual([pct.value, margin.value], ["0.5", "0.02"]);
  // key by key: each render wrote the number back into the field ("0." became 0), so 0.05 was sent as 5 and 2.5 as 52. A
  // number field reads "0." as "0" (Chromium; _dom.mjs does the same), and shows what was typed
  assert.deepEqual(await type(margin, "0.05"), ["0", "0", "0.0", "0.05"]);
  assert.deepEqual(await type(pct, "2.5"), ["2", "2", "2.5"]);
  assert.deepEqual([margin.shownText, pct.shownText], ["0.05", "2.5"]);
  await click(byText(root, "button", "Run tuning"));
  assert.deepEqual(ops, [["tune", { outlierPct: 2.5, margin: 0.05 }]]);
  // a value outside the field's range, or none, is not sent
  await type(margin, "0.7");
  await click(byText(root, "button", "Run tuning"));
  await type(pct, "");
  await click(byText(root, "button", "Run tuning"));
  assert.equal(ops.length, 1);
  assert.deepEqual(toasts, [["Not tuned: Margin must be a number from 0 to 0.5 (got 0.7)", "error"],
    ["Not tuned: Outlier percentile must be a number from 0 to 50; Margin must be a number from 0 to 0.5 (got 0.7)", "error"]]);
  render(null, root);
  assert.deepEqual(tuneParams({ outlierPct: " 1 ", margin: "0" }), { params: { outlierPct: 1, margin: 0 } });
  assert.deepEqual(tuneParams({ outlierPct: "51", margin: "x" }), { error: "Not tuned: Outlier percentile must be a number from 0 to 50 (got 51); Margin must be a number from 0 to 0.5 (got x)" });
});

// ---- the page (app.jsx) with this version's engine: two browser tabs' engines sharing one store ----

const textFile = (name, text) => { const b = Buffer.from(text); return { name, data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
const CFG = makeConfig();
const PARAMS = { idle_gap: CFG.idle_gap, window: CFG.window, min_flows: CFG.min_flows, session_cap: CFG.session_cap, sources: CFG.sources, internal_nets: CFG.internal_nets };
const sessionsFile = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: PARAMS, sessions: aggs }));
const DAY4 = Date.UTC(2026, 11, 4) / 1000;
// the live sessions: the 16 source IPs as on the baseline's days, and 10.30.0.1-3 each reaching 12 new SSH peers (the run's
// 3 anomalies, OUTLIER and CLUSTER, attack score 3)
const LIVE = [...Array.from({ length: 16 }, (_, s) => aggAt(`10.30.0.${s + 1}`, DAY4 + 9 * 3600 + s, [[`10.40.${s}.1`, "445/tcp"], [`10.40.${s}.2`, "389/tcp"]])),
  ...[1, 2, 3].map((s) => aggAt(`10.30.0.${s}`, DAY4 + 14 * 3600, Array.from({ length: 12 }, (_, i) => [`198.51.100.${i + 10 * s}`, "22/tcp"])))];

/**
 * Two browser tabs' engines, A and B, over one store (as two tabs share IndexedDB): a baseline of 16 source IPs over 3
 * days, A with the live sessions loaded, and with analysed the run made.
 */
async function twoTabs({ analysed = true } = {}) {
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb }), B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "forms" });
  await A.call("loadFiles", { purpose: "baseline", files: [sessionsFile(capAggs({ servers: 16, days: 3 }))] });
  await A.call("buildBaseline", { mode: "replace" });
  await A.call("loadFiles", { purpose: "live", files: [sessionsFile(LIVE)] });
  if (analysed) await A.call("detect", {});
  await B.call("init", { dbName: "forms" });
  return { A, B };
}

const DISPOSITION_LABELS = ["True positive", "False positive", "Expected", "Unknown"];

/**
 * The page (App) on engine `host`, as in a worker (arguments, results and events are copies), opened at #hash and inside
 * Splunk Web. page.holds: the methods whose replies wait for page.release() (the engine has done the call); page.fails: the
 * methods whose next call fails. page.open(label) clicks a tab of the page. The progress box's Cancel cancels the engine's
 * operation (host.cancel). ui: the bundled page (appUi: the chart views as placeholders; pageUi: some as they are); env: the
 * page's Splunk Web environment (default: inside Splunk Web, every search link "#search").
 */
async function appPage(host, hash, { ui: pageBundle = appUi, env: pageEnv = null } = {}) {
  const { h, render, App } = pageBundle;
  const { document, root } = newPage({ hash: `#${hash}` });
  globalThis.confirm = () => true;
  const listeners = new Set();
  host.emit = (ev) => { for (const fn of listeners) fn(structuredClone(ev)); };
  const page = { root, document, calls: [], holds: new Set(), held: [], fails: new Set() };
  const engine = {
    mode: "worker", cancel() { host.cancel(); },
    on(fn) { listeners.add(fn); return () => listeners.delete(fn); },
    async call(method, args = {}) {
      page.calls.push({ method, args: structuredClone(args) });
      if (page.fails.delete(method)) throw new Error(`${method} failed (test)`);
      const r = structuredClone(await host.call(method, structuredClone(args)));
      if (page.holds.has(method)) await new Promise((res) => page.held.push(res));
      return r;
    },
  };
  const env = pageEnv || { inSplunk: true, root: "", locale: "en-US", app: "fortiprint", port: "8000", staticBase: "/static/", user: "tester",
    version: "Splunk 10", searchUrl: () => "#search" };
  render(h(App, { engine, env }), root);
  await settle(8);
  Object.assign(page, {
    async release() { page.holds.clear(); for (const r of page.held.splice(0)) r(); await settle(8); },
    tab: (label) => find(root, (el) => el.getAttribute("role") === "tab" && el.textContent.startsWith(label)),
    selected: () => find(root, (el) => el.getAttribute("role") === "tab" && el.getAttribute("aria-selected") === "true")?.textContent,
    async open(label) { await click(page.tab(label)); await settle(4); },
    field: (id) => document.getElementById(id),
    button: (text) => byText(root, "button", text),
    note: () => document.getElementById(SAVED_ELSEWHERE_ID),
    sent: (method) => page.calls.filter((c) => c.method === method).at(-1)?.args,
    toasts: () => findAll(root, (el) => (el.getAttribute("class") || "").startsWith("fp-toast ")).map((el) => el.textContent),
    // the toasts shown at `level` (info, warn, error: the toast's colour)
    toastsOf: (level) => findAll(root, (el) => el.getAttribute("class") === `fp-toast ${level}`).map((el) => el.textContent),
    card: (title) => find(root, (el) => el.localName === "section" && find(el, (x) => x.localName === "h2")?.textContent.startsWith(title)),
    noteBox: () => find(root, (el) => el.localName === "textarea" && el.getAttribute("aria-label") === "Disposition note"),
    // the session panel's disposition: the label pressed and the note box's text
    panel: () => ({ pressed: findAll(root, (el) => el.localName === "button" && el.getAttribute("aria-pressed") === "true")
      .map((el) => el.textContent).find((t) => DISPOSITION_LABELS.includes(t)) ?? null, note: page.noteBox()?.value ?? null }),
    close: () => render(null, root),
  });
  return page;
}

test("page: an unsaved Settings edit is kept while another tab of the page is shown, which marks the Settings tab; Save shows the saved values at once", LIMIT, async () => {
  const { A, B } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const minFlows = () => page.field("fp-set-min_flows"), cluster = () => page.field("fp-set-cluster_threshold");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  assert.deepEqual([minFlows().value, cluster().value], [String(CFG.min_flows), String(CFG.cluster_threshold)]);
  await type(minFlows(), "7");
  await type(cluster(), "0.96");
  // Overview shown: the Settings view is gone (app.jsx), its edits are kept, and its tab says so
  await page.open("Overview");
  assert.ok(!minFlows(), "the Settings view is not shown");
  assert.ok(marked());
  assert.equal(page.tab("Settings").getAttribute("title"), UNSAVED_SETTINGS);
  assert.equal(page.tab("Settings").textContent, "Settings (unsaved changes)");
  // what a screen reader names the tab: its words, which an aria-label or aria-hidden would take away (the other tabs are
  // named by their labels)
  assert.equal(accessibleName(page.tab("Settings")), "Settings (unsaved changes)");
  assert.deepEqual(findAll(page.root, (el) => el.getAttribute("role") === "tab").map(accessibleName),
    ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat IPs", "Destinations", "Network graph", "Embedding map", "Vector DB", "Data & baseline", "Settings (unsaved changes)"]);
  await page.open("Settings");
  assert.deepEqual([minFlows().value, cluster().value], ["7", "0.96"]);
  assert.ok(!marked(), "no mark on the tab shown");
  assert.equal(accessibleName(page.tab("Settings")), "Settings");
  // another browser tab saves Minimum flows 8 meanwhile: this page learns it at its next engine call (the Data tab asks for
  // its SPL), keeps the edits, and lists the field
  await page.open("Overview");
  await B.call("setConfig", { cfg: { min_flows: 8 } });
  await page.open("Data & baseline");
  await page.open("Settings");
  assert.deepEqual([minFlows().value, cluster().value], ["7", "0.96"]);
  assert.equal(page.note().textContent, savedElsewhereNote(["min_flows"], { min_flows: 8 }));
  // Save sends the kept edits, and the form shows the saved values at once, before the page's refresh ends
  page.holds.add("status");
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: { min_flows: 7, cluster_threshold: 0.96 }, settings: {} });
  assert.deepEqual([minFlows().value, cluster().value, !!page.note()], ["7", "0.96", false]);
  await page.release();
  assert.ok(page.toasts().includes("Settings saved"));
  await page.open("Overview");
  assert.ok(!marked(), "nothing unsaved after Save");
  // an edit that another tab then saves with the same value is no longer unsaved: the mark goes
  await page.open("Settings");
  await type(minFlows(), "9");
  await page.open("Overview");
  assert.ok(marked());
  await B.call("setConfig", { cfg: { min_flows: 9 } });
  await page.open("Data & baseline");
  assert.ok(!marked());
  page.close();
});

// A source check, not a rendered one: style.css's rules and the elements' inline styles matched to the rendered Settings tab
// (test/_css.mjs) at each screen width and media setting the sheet's @media rules tell apart. The test DOM has no layout, so
// what is checked is what the rules declare, as a browser's cascade picks them, not what it draws: the properties named
// below, not, for instance, another element drawn over the dot or the dot's colour against what is around it (those only
// the screenshots and web checks show)
test("page: style.css shows the Settings tab's dot and keeps its words for screen readers only (source check of the rules matched to the rendered tab)", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  page.root.setAttribute("class", "fp-root"); // main.jsx mounts the page in .fp-root, which style.css scopes its rules to
  await type(page.field("fp-set-min_flows"), "7");
  await page.open("Overview");
  const tab = page.tab("Settings");
  const dot = find(tab, (el) => el.getAttribute("class") === "fp-tabdot");
  const words = find(tab, (el) => el.getAttribute("class") === "fp-sr");
  assert.ok(dot && words && words.parentNode === dot && words.textContent === " (unsaved changes)");
  // screen readers: nothing from the words up to the page is aria-hidden (the rendered attributes)
  const upFrom = (el) => { const out = []; for (let n = el; n && n !== page.root.parentNode; n = n.parentNode) out.push(n); return out; };
  for (const n of upFrom(words)) assert.notEqual(n.getAttribute("aria-hidden"), "true", `${n.localName}.${n.getAttribute("class")} aria-hidden`);
  const css = styleSheet();
  const px = (v) => (v === "0" ? 0 : /^-?\d+(\.\d+)?px$/.test(v ?? "") ? parseFloat(v) : NaN);
  const opacity = (v) => (v === undefined || !/^[\d.]+%?$/.test(v) ? 1 : parseFloat(v) / (v.endsWith("%") ? 100 : 1));
  const visible = (v) => [undefined, "visible", "inherit", "unset", "initial", "revert"].includes(v);
  // properties that hide, clip, shrink, move or fade an element and its content: allowed only at a value with no effect
  const NO_EFFECT = { "clip-path": ["none"], clip: ["auto"], transform: ["none"], scale: ["none", "1"], translate: ["none"], filter: ["none"],
    "mask-image": ["none"], zoom: ["normal", "1", "100%", "reset"], "content-visibility": ["visible"] };
  // each screen width and media setting style.css's @media rules tell apart (its breakpoint between 1100 and 1101 px), both themes
  const cases = css.mediaCases();
  assert.ok(cases.some((m) => m.width === 1100) && cases.some((m) => m.width === 1101), JSON.stringify(cases));
  for (const media of cases) for (const [theme, accent] of [["light", "#1b64be"], ["dark", "#519ced"]]) {
    page.root.setAttribute("data-theme", theme);
    const at = `${theme} theme, ${JSON.stringify(media)}`;
    const style = (n) => css.style(n, media);
    // the dot: an inline block in the tab's line (not positioned elsewhere), 4 to 12 px wide and high whatever its minimum and
    // maximum sizes, its margins at most 12 px, round, filled with the theme's accent colour with no background image over it
    const d = style(dot);
    assert.equal(d.display, "inline-block", at);
    assert.ok([undefined, "static"].includes(d.position), `position ${d.position} (${at})`);
    for (const k of ["width", "height"]) {
      const size = px(d[k]);
      assert.ok(size >= 4 && size <= 12, `${k} ${d[k]} (${at})`);
      assert.ok([undefined, "none"].includes(d[`max-${k}`]) || px(d[`max-${k}`]) >= size, `max-${k} ${d[`max-${k}`]} (${at})`);
      assert.ok([undefined, "auto"].includes(d[`min-${k}`]) || px(d[`min-${k}`]) <= 12, `min-${k} ${d[`min-${k}`]} (${at})`);
    }
    for (const side of ["top", "right", "bottom", "left"]) {
      const m = d[`margin-${side}`];
      assert.ok(m === undefined || Math.abs(px(m)) <= 12, `margin-${side} ${m} (${at})`);
    }
    for (const c of ["top-left", "top-right", "bottom-right", "bottom-left"]) assert.equal(d[`border-${c}-radius`], "50%", `${c} (${at})`);
    assert.equal(normColor(d["background-color"]), accent, at);
    assert.ok([undefined, "none"].includes(d["background-image"]), `background-image ${d["background-image"]} (${at})`);
    // the dot and every element around it up to the page: displayed, visible, not clipped, transformed, filtered, masked or
    // zoomed, and together at least half opaque
    let alpha = 1;
    for (const n of upFrom(dot)) {
      const st = style(n), where = `${n.localName}.${n.getAttribute("class")} (${at})`;
      assert.notEqual(st.display, "none", where);
      assert.ok(visible(st.visibility), `visibility ${st.visibility}: ${where}`);
      for (const [k, ok] of Object.entries(NO_EFFECT)) assert.ok(st[k] === undefined || ok.includes(st[k]), `${k} ${st[k]}: ${where}`);
      alpha *= opacity(st.opacity);
    }
    assert.ok(alpha >= 0.5, `opacity ${alpha} (${at})`);
    // the words: taken out of the flow and clipped to nothing (1 by 1 px whatever their minimum size, overflow hidden both
    // ways, clip-path inset(50%) or clip rect(0 0 0 0)), on one line; and still there for screen readers: they and every
    // element around them displayed, visible and not skipping their content (content-visibility), which would hide them
    // from screen readers too
    const w = style(words);
    assert.deepEqual([w.position, w.width, w.height, w["overflow-x"], w["overflow-y"], w["white-space"]], ["absolute", "1px", "1px", "hidden", "hidden", "nowrap"], `${JSON.stringify(w)} (${at})`);
    for (const k of ["min-width", "min-height"]) assert.ok([undefined, "auto", "0", "0px", "1px"].includes(w[k]), `${k} ${w[k]} (${at})`);
    assert.ok(w["clip-path"] === "inset(50%)" || /^rect\(0(px)?,? 0(px)?,? 0(px)?,? 0(px)?\)$/.test(w.clip ?? ""), `${JSON.stringify(w)} (${at})`);
    for (const n of upFrom(words)) {
      const st = style(n), where = `${n.localName}.${n.getAttribute("class")} (${at})`;
      assert.ok(st.display !== "none" && visible(st.visibility) && [undefined, "visible", "auto"].includes(st["content-visibility"]), `${JSON.stringify(st)}: ${where}`);
    }
  }
  // ...and the tab's own text is its label: the words are inside the dot, not beside it
  assert.equal(tab.textContent, "Settings (unsaved changes)");
  assert.equal(tab.getAttribute("title"), UNSAVED_SETTINGS);
  page.close();
});

test("page: Analyse goes to Overview only from Data & baseline, from every other tab of the page it stays; the Data tab's typed fields are kept between visits; the learn box Analyse saved follows the settings again", LIMIT, async () => {
  const { A, B } = await twoTabs({ analysed: false });
  const page = await appPage(A, "data");
  // detection runs while the user opens Settings and types there: the page stays on Settings, with the edit
  page.holds.add("detect");
  await click(page.button("Analyse"));
  await page.open("Settings");
  await type(page.field("fp-set-min_flows"), "6");
  await page.release();
  assert.equal(page.selected(), "Settings");
  assert.equal(page.field("fp-set-min_flows").value, "6");
  assert.ok(page.toasts().includes("3 anomalies in 19 sessions"));
  // every tab of the page, as its tab bar lists them: one opened while detection runs is kept when it ends (its view shown,
  // not Overview's); from Data & baseline itself, Analyse goes on to Overview
  const labels = findAll(page.root, (el) => el.getAttribute("role") === "tab").map((el) => el.textContent.replace(/\d+$/, "").replace(" (unsaved changes)", ""));
  assert.deepEqual(labels, ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat IPs", "Destinations", "Network graph", "Embedding map", "Vector DB", "Data & baseline", "Settings"]);
  // what each tab shows (app.jsx; the chart views are placeholders here)
  const VIEW = { Overview: "overview", Patterns: "patterns", Campaigns: "campaigns", "Threat IPs": "threats", Destinations: "destinations", "Network graph": "graph", "Embedding map": "map", "Vector DB": "vdb" };
  const shows = (label) => (VIEW[label] ? !!find(page.root, (el) => el.getAttribute("data-view") === VIEW[label])
    : label === "Anomalies" ? !!find(page.root, (el) => el.localName === "h2" && el.textContent === "Anomalies (3)")
    : label === "Settings" ? !!page.field("fp-set-min_flows") : !!page.button("Analyse"));
  for (const label of labels) {
    await page.open("Data & baseline");
    page.holds.add("detect");
    await click(page.button("Analyse"));
    await page.open(label);
    const n = page.calls.filter((c) => c.method === "detect").length;
    await page.release();
    const expected = label === "Data & baseline" ? "Overview" : label;
    assert.ok(page.selected().startsWith(expected), `Analyse from ${label}: ${page.selected()}`);
    assert.ok(shows(expected), `${expected} shown`);
    if (expected !== "Overview") assert.ok(!find(page.root, (el) => el.getAttribute("data-view") === "overview"), `not Overview (${label})`);
    assert.equal(n, page.calls.filter((c) => c.method === "detect").length);
  }
  // without a hold too, from Data & baseline: Overview
  await page.open("Data & baseline");
  await click(page.button("Analyse"));
  assert.equal(page.selected(), "Overview");
  assert.ok(find(page.root, (el) => el.getAttribute("data-view") === "overview"));

  // the Detect range typed and not used yet is there again after a visit to another tab
  await page.open("Data & baseline");
  const earliest = () => fieldIn(page.card("Detect"), "Earliest");
  assert.equal(earliest().value, "-24h@h");
  await type(earliest(), "-36h@h");
  await page.open("Settings");
  await page.open("Data & baseline");
  assert.equal(earliest().value, "-36h@h");

  // the learn box ticked and saved by an Analyse whose detection then fails: the page shows the saved settings at once, so
  // the box is no longer an edit and follows them: another tab's Analyse without it unticks it here too
  const learn = () => find(page.root, (el) => el.getAttribute("type") === "checkbox" && el.parentNode?.textContent.includes("fold clean sessions"));
  await toggle(learn());
  page.fails.add("detect");
  await click(page.button("Analyse"));
  assert.equal((await B.call("status")).settings.learn, true);
  assert.equal(page.selected(), "Data & baseline");
  await B.call("setConfig", { settings: { learn: false } });
  // this page's next engine call brings the change (the SPL card asks again for the Detect source IP list typed)
  await type(page.field("fp-hosts-live"), "10.30.0.1");
  assert.equal(learn().checked, false);
  page.close();
});

// A tab chosen right after a keystroke: the key's render has happened, its effects have not (they run after the next paint
// in a browser), and the click unmounts the view; Settings and Data & baseline keep their drafts at each render, so the key
// is there when the view opens again (kept in an effect, the last key was lost)
test("page: a key typed on Settings, then another tab chosen before the page's effects ran: the key is kept, marked and saved", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const minFlows = () => page.field("fp-set-min_flows");
  await type(minFlows(), "7");
  await type(minFlows(), "4", { clear: false, settleEach: false });
  await microtasks();
  assert.equal(minFlows().value, "74");
  await page.open("Overview");
  assert.ok(find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot"), "the Settings tab is marked");
  await page.open("Settings");
  assert.equal(minFlows().value, "74");
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: { min_flows: 74 }, settings: {} });
  page.close();
});

test("page: a key typed on Data & baseline, then another tab chosen before the page's effects ran: the key is kept", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const page = await appPage(A, "data");
  const earliest = () => fieldIn(page.card("Detect"), "Earliest");
  await type(earliest(), "-36h@");
  await type(earliest(), "h", { clear: false, settleEach: false });
  await microtasks();
  assert.equal(earliest().value, "-36h@h");
  await page.open("Settings");
  await page.open("Data & baseline");
  assert.equal(earliest().value, "-36h@h");
  page.close();
});

// The Settings tab's mark and the note about values saved elsewhere count the edits Save would send or refuse, as Save does:
// a field the chosen data source hides keeps its saved value at Save (the data model fields under raw events, the base
// search under a data model source, Accelerated summaries only except under tstats), so an edit there that is hidden again
// marks nothing, and is listed again once its field is shown again
test("page: a data source field edited, then hidden again by the source chosen, marks nothing and is not listed; Save sends nothing for it", LIMIT, async () => {
  const { A, B } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  // whether the Settings tab is marked while another tab of the page is shown (Overview; then back to Settings)
  const markedAway = async () => { await page.open("Overview"); const m = marked(); await page.open("Settings"); return m; };
  const source = () => page.field("fp-set-source");
  // another browser tab's save, which this page learns at its next engine call (the Data tab asks for its SPL)
  const savedElsewhere = async (settings) => { await B.call("setConfig", { settings }); await page.open("Data & baseline"); await page.open("Settings"); };

  // raw events saved: the data model fields edited under the data model sources, then raw events chosen again
  await choose(source(), "datamodel");
  await type(page.field("fp-set-dataModel"), "Other.Traffic");
  await type(page.field("fp-set-dmFilter"), "index=fw");
  await choose(source(), "tstats");
  await toggle(page.field("fp-set-dmSummariesOnly"));
  await choose(source(), "raw");
  assert.ok(!page.field("fp-set-dataModel") && !page.field("fp-set-dmFilter") && !page.field("fp-set-dmSummariesOnly"), "hidden");
  assert.equal(await markedAway(), false, "raw events: hidden data model fields mark nothing");
  // another tab saves another data model: not listed while its field is hidden (Save would keep the saved one)
  await savedElsewhere({ dataModel: "Third.Traffic" });
  assert.ok(!page.note(), "no note for a hidden field");
  assert.equal(await markedAway(), false);
  // shown again, the edits are there, listed and marked
  await choose(source(), "datamodel");
  assert.deepEqual([page.field("fp-set-dataModel").value, page.field("fp-set-dmFilter").value], ["Other.Traffic", "index=fw"]);
  assert.ok(page.note().textContent.includes("Data model (saved: Third.Traffic)"));
  assert.equal(await markedAway(), true);
  await choose(source(), "raw");
  assert.equal(await markedAway(), false);
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: {} });
  assert.equal((await B.call("status")).settings.dataModel, "Third.Traffic");

  // CIM data model events saved: the base search edited under raw events, Accelerated summaries only under tstats
  await savedElsewhere({ source: "datamodel" });
  assert.equal(source().value, "datamodel");
  await choose(source(), "raw");
  await type(page.field("fp-set-baseSearch"), "index=fw sourcetype=traffic");
  await choose(source(), "tstats");
  await toggle(page.field("fp-set-dmSummariesOnly"));
  assert.equal(await markedAway(), true, "tstats chosen: the source and the box are changes");
  await choose(source(), "datamodel");
  assert.ok(!page.field("fp-set-baseSearch") && !page.field("fp-set-dmSummariesOnly"), "hidden");
  assert.equal(await markedAway(), false, "data model events: the hidden base search and box mark nothing");
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: {} });
  assert.equal((await B.call("status")).settings.dmSummariesOnly, false);

  // accelerated summaries saved: the base search edited under raw events, then tstats chosen again
  await savedElsewhere({ source: "tstats" });
  await choose(source(), "raw");
  await type(page.field("fp-set-baseSearch"), "index=fw");
  await choose(source(), "tstats");
  assert.equal(await markedAway(), false, "tstats: the hidden base search marks nothing");
  // the box shown under tstats is a change
  await toggle(page.field("fp-set-dmSummariesOnly"));
  assert.equal(await markedAway(), true);
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: { dmSummariesOnly: true } });
  assert.equal(await markedAway(), false);
  page.close();
});

test("page: the Settings tab is marked for an edit Save would send or refuse, not for text Save reads as the saved value", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  const markedAway = async () => { await page.open("Overview"); const m = marked(); await page.open("Settings"); return m; };
  const nets = page.field("fp-set-internal_nets").value, base = page.field("fp-set-baseSearch").value;
  // the same networks with a blank line, the base search with spaces around it: Save sends nothing
  await type(page.field("fp-set-internal_nets"), `${nets}\n`);
  await type(page.field("fp-set-baseSearch"), ` ${base} `);
  assert.equal(await markedAway(), false);
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: {} });
  // a field emptied: Save refuses it (it is marked and named), so it is a change not saved
  await type(page.field("fp-set-min_flows"), "");
  assert.equal(await markedAway(), true);
  await click(page.button("Save settings"));
  assert.ok(page.toasts().some((t) => t.startsWith("Settings not saved: Minimum flows must be filled in")));
  // the base search changed: sent
  await type(page.field("fp-set-min_flows"), String(CFG.min_flows));
  await type(page.field("fp-set-baseSearch"), "index=fw");
  assert.equal(await markedAway(), true);
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: { baseSearch: "index=fw" } });
  assert.equal(await markedAway(), false);
  // a data model Save refuses: marked, and not sent; hidden again under raw events (Save keeps the saved one): not marked
  await choose(page.field("fp-set-source"), "datamodel");
  await type(page.field("fp-set-dataModel"), "no model");
  assert.equal(await markedAway(), true);
  const n = page.calls.filter((c) => c.method === "setConfig").length;
  await click(page.button("Save settings"));
  assert.ok(page.toasts().some((t) => t.startsWith("Data model must be \"Model.Dataset\"")), page.toasts().join(" | "));
  assert.equal(page.calls.filter((c) => c.method === "setConfig").length, n, "refused: not sent");
  await choose(page.field("fp-set-source"), "raw");
  assert.equal(await markedAway(), false);
  page.close();
});

// Every field of the Settings form, each changed alone to a value the form's checks and the engine accept: the Settings tab
// is marked while another tab of the page is shown; when another browser tab then saves a third value for it, the note lists
// the field with that value (not for a box or a two-way choice, which have no third value); Save sends the field alone, and
// the mark goes. Right after each save, the field's other spellings of the saved value (text Save reads as the saved value)
// mark nothing and Save sends nothing: so a field the mark never counts fails here, as well as one it counts too often.
test("page: each field of the Settings form changed alone marks the Settings tab, is listed when saved elsewhere, and Save sends it alone; its text read as the saved value marks nothing", LIMIT_SLOW, async () => {
  const { A, B } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  const markedAway = async () => { await page.open("Overview"); const m = marked(); await page.open("Settings"); return m; };
  const f = (k) => page.field(`fp-set-${k}`);
  const APPROVED = "10.30.5.10/32, vulnerability scanner, SecOps, 2027-06-30", ROLES = "10.30.0.0/16, server";
  const INTEL = "203.0.113.7, partner feed, 80\n203.0.113.8, feed a, b,", IGNORE = "203.0.113.7, ticket 7, 2027-06-30\n203.0.113.9, ticket 8, 2026-01-01,";
  // { k: the field, change, sent: [the part of what Save sends, the value sent], other: the value another tab saves meanwhile,
  //   same: other spellings of the value saved }
  const typed = (k, text, sent, other, same = []) => ({ k, change: () => type(f(k), text), sent, other, same: same.map((t) => () => type(f(k), t)) });
  const number = (k, text, other, same) => typed(k, text, ["cfg", Number(text)], other, same);
  const CHANGES = [
    // the data source card: the base search under raw events, the data model fields under the data model sources, the box
    // under tstats; the source itself each time it is chosen
    typed("baseSearch", "index=fw", ["settings", "index=fw"], "index=other", ["  index=fw "]),
    { k: "source", change: () => choose(f("source"), "datamodel"), sent: ["settings", "datamodel"], other: "tstats" },
    typed("dataModel", "Other.Traffic", ["settings", "Other.Traffic"], "Third.Traffic", [" Other.Traffic  "]),
    typed("dmFilter", "index=fw", ["settings", "index=fw"], "index=other", [" index=fw "]),
    { k: "source", change: () => choose(f("source"), "tstats"), sent: ["settings", "tstats"], other: "raw" },
    { k: "dmSummariesOnly", change: () => toggle(f("dmSummariesOnly")), sent: ["settings", true] },
    { k: "source", change: () => choose(f("source"), "raw"), sent: ["settings", "raw"], other: "datamodel" },
    typed("sliceEvents", "5000000", ["settings", 5000000], 6000000, ["5e6", "5000000.0"]),
    { k: "internal_nets", change: () => type(f("internal_nets"), `${f("internal_nets").value}\n203.0.113.0/24`), sent: ["cfg", [...CFG.internal_nets, "203.0.113.0/24"]],
      other: [...CFG.internal_nets, "198.51.100.0/24"],
      same: [() => type(f("internal_nets"), `${f("internal_nets").value}\n\n`), () => type(f("internal_nets"), f("internal_nets").value.split("\n").join(", "))] },
    // the detection fields, in the form's order
    number("idle_gap", "3600", 2400), number("window", "1800", 1200),
    { k: "session_cap", change: () => choose(f("session_cap"), "43200"), sent: ["cfg", 43200], other: 28800 },
    number("min_flows", "7", 6, ["7.0"]),
    { k: "sources", change: () => choose(f("sources"), "all"), sent: ["cfg", "all"] },
    number("min_history", "4", 5), number("rare_peer_max_sources", "2", 3), number("burst_window", "12", 14), number("burst_distinct", "25", 30),
    number("sweep_hosts", "16", 17), number("vscan_ports", "16", 17), number("lateral_hosts", "6", 7), number("deny_ratio", "0.35", 0.4, [".35"]),
    number("beacon_min_flows", "7", 8), number("beacon_max_cv", "0.15", 0.2), number("upload_bytes", "200000000", 300000000, ["2e8"]),
    number("upload_ratio", "12", 14), number("retry_min_flows", "7", 8), number("auth_repeat_flows", "21", 22), number("broad_hosts", "11", 12),
    number("broad_services", "6", 7), number("min_timing_intervals", "6", 7), number("outlier_threshold", "0.85", 0.8),
    number("cap_outlier_threshold", "0.8", 0.7, ["0.80"]), number("cluster_threshold", "0.96", 0.95), number("cluster_min_hosts", "4", 5),
    { k: "cluster_require_signals", change: () => toggle(f("cluster_require_signals")), sent: ["cfg", false] },
    // the annotation lists: a comment line or a blank line is not an entry
    typed("approved_sources", APPROVED, ["cfg", parseApprovedSources(APPROVED).entries], parseApprovedSources("10.30.5.11/32, backup server, IT").entries,
      [`# reviewed\n${APPROVED}`]),
    typed("asset_roles", ROLES, ["cfg", parseAssetRoles(ROLES).entries], parseAssetRoles("10.31.0.0/16, workstation").entries, [`${ROLES}\n\n`]),
    // the Campaigns card (spec 2.11): the history box (a setting), the days and the similarity (config)
    { k: "campaignHistory", change: () => toggle(f("campaignHistory")), sent: ["settings", false] },
    number("campaign_history_days", "45", 60, ["45.0"]), number("campaign_similarity", "0.97", 0.98, ["0.970"]),
    // the Threat intelligence card (spec 2.11): the built-in box, the two lists (a comment or blank line is not an entry),
    // the minimum weight, and Search all traffic of a Splunk load (a setting)
    { k: "intel_builtin", change: () => toggle(f("intel_builtin")), sent: ["cfg", false] },
    typed("intel_list", INTEL, ["cfg", parseIntelList(INTEL).entries], parseIntelList("198.51.100.9, other feed").entries, [`# partner\n${INTEL}`]),
    typed("intel_ignore", IGNORE, ["cfg", parseIntelIgnore(IGNORE).entries], parseIntelIgnore("198.51.100.9, other, 2027-01-01").entries, [`${IGNORE}\n\n`]),
    number("intel_min_weight", "5", 6, ["5.0"]),
    { k: "intelContacts", change: () => toggle(f("intelContacts")), sent: ["settings", false] },
  ];
  // every field of the form is changed
  assert.deepEqual([...new Set(CHANGES.map((c) => c.k))].sort(), Object.keys(settingsFields(CFG0, SETTINGS0)).sort());
  for (const { k, change, sent: [part, value], other, same = [] } of CHANGES) {
    await change();
    assert.equal(await markedAway(), true, `${k} changed: marked`);
    if (other !== undefined) {
      // another browser tab saves a third value; this page learns it at its next engine call (the Data tab asks for its SPL)
      await B.call("setConfig", { [part]: { [k]: other } });
      await page.open("Data & baseline");
      await page.open("Settings");
      assert.ok(page.note()?.textContent.includes(`${FORM_LABEL[k]} (saved: `), `${k} saved elsewhere: listed (${page.note()?.textContent})`);
    }
    await click(page.button("Save settings"));
    assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: {}, [part]: { [k]: value } }, k);
    assert.equal(await markedAway(), false, `${k} saved: not marked`);
    for (const spelling of same) {
      await spelling();
      assert.equal(await markedAway(), false, `${k}: ${JSON.stringify(f(k).value)} is the saved value: not marked`);
      await click(page.button("Save settings"));
      assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: {} }, `${k}: ${JSON.stringify(f(k).value)}`);
    }
  }
  page.close();
});

// The mark is worked out while another tab of the page is shown, from the draft the Settings view kept at its last render:
// a data source another browser tab saved since shows or hides the edited field when the Settings view is shown again, so
// the mark goes with what Save would then send, not with the source the kept draft last showed
test("page: another browser tab's save of the data source, learned while the Settings view is not shown, marks or unmarks the Settings tab as Save would then do", LIMIT, async () => {
  const { A, B } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  const source = () => page.field("fp-set-source");
  // raw events saved: the data model edited under data model events, then raw events chosen again (hidden: no mark)
  await choose(source(), "datamodel");
  await type(page.field("fp-set-dataModel"), "Other.Traffic");
  await choose(source(), "raw");
  await page.open("Overview");
  assert.equal(marked(), false);
  // another tab saves data model events: this page learns it on Data & baseline (its SPL card's call); the data model field
  // will be shown with the edit, and Save would send it
  await B.call("setConfig", { settings: { source: "datamodel" } });
  await page.open("Data & baseline");
  assert.equal(page.selected(), "Data & baseline");
  assert.equal(marked(), true, "the edited data model is shown again by the saved source");
  await page.open("Settings");
  assert.deepEqual([source().value, page.field("fp-set-dataModel").value], ["datamodel", "Other.Traffic"]);
  await page.open("Overview");
  assert.equal(marked(), true);
  // the other tab saves raw events again: the field will be hidden, and Save would keep the saved data model
  await B.call("setConfig", { settings: { source: "raw" } });
  await page.open("Data & baseline");
  assert.equal(marked(), false, "the edited data model is hidden again by the saved source");
  await page.open("Settings");
  assert.ok(!page.field("fp-set-dataModel"));
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: {}, settings: {} });
  page.close();
});

// Save fills an emptied Data model and an emptied raw-events Base search with their defaults (settingsform.js settingsToSave),
// and the mark counts what Save would send: emptied while the default is saved, nothing; while another value is saved, the
// default (040g audit A3, A4)
test("page: an emptied Data model or raw-events Base search is saved as its default: emptied while the default is saved it marks nothing and Save sends nothing; while another is saved it marks the tab and Save sends the default", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  const markedAway = async () => { await page.open("Overview"); const m = marked(); await page.open("Settings"); return m; };
  const save = async () => { await click(page.button("Save settings")); return page.sent("setConfig"); };
  const stored = async (k) => (await A.call("status")).settings[k];
  const DEFAULT_DM = SETTINGS0.dataModel, DEFAULT_BASE = SETTINGS0.baseSearch;
  // raw events: the Base search emptied while the default macro is saved
  await type(page.field("fp-set-baseSearch"), "");
  assert.equal(await markedAway(), false, "Base search emptied, the default saved: nothing to save");
  assert.deepEqual(await save(), { cfg: {}, settings: {} });
  assert.equal(await stored("baseSearch"), DEFAULT_BASE);
  // another base search saved, then emptied: Save sends the default macro
  await type(page.field("fp-set-baseSearch"), "index=fw");
  assert.deepEqual(await save(), { cfg: {}, settings: { baseSearch: "index=fw" } });
  await type(page.field("fp-set-baseSearch"), "");
  assert.equal(await markedAway(), true, "Base search emptied, another saved: the default would be saved");
  assert.deepEqual(await save(), { cfg: {}, settings: { baseSearch: DEFAULT_BASE } });
  assert.equal(await stored("baseSearch"), DEFAULT_BASE);
  // CIM data model events: the Data model emptied while the default is saved
  await choose(page.field("fp-set-source"), "datamodel");
  assert.deepEqual(await save(), { cfg: {}, settings: { source: "datamodel" } });
  await type(page.field("fp-set-dataModel"), "");
  assert.equal(await markedAway(), false, "Data model emptied, the default saved: nothing to save");
  assert.deepEqual(await save(), { cfg: {}, settings: {} });
  assert.equal(await stored("dataModel"), DEFAULT_DM);
  // another data model saved, then emptied: Save sends the default
  await type(page.field("fp-set-dataModel"), "Other.Traffic");
  assert.deepEqual(await save(), { cfg: {}, settings: { dataModel: "Other.Traffic" } });
  await type(page.field("fp-set-dataModel"), "");
  assert.equal(await markedAway(), true, "Data model emptied, another saved: the default would be saved");
  assert.deepEqual(await save(), { cfg: {}, settings: { dataModel: DEFAULT_DM } });
  assert.equal(await stored("dataModel"), DEFAULT_DM);
  assert.equal(await markedAway(), false);
  page.close();
});

// Every check the Settings form refuses with, each alone: the edit marks the Settings tab while another tab of the page is
// shown, Save refuses it (names it, sends nothing), and the field's saved text again marks nothing. An approved source or
// asset role line refused alone changes nothing Save would send (its list keeps only valid lines), so only the refusal marks
// it (040g audit A5), as does an emptied number field (Save would keep its stored value). Internal networks that are not CIDR
// ranges are a change Save would send too when every stored entry is a CIDR range, but not always: the next test.
test("page: an edit Save refuses marks the Settings tab, whichever check refuses it, and is not sent", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  const markedAway = async () => { await page.open("Overview"); const m = marked(); await page.open("Settings"); return m; };
  const f = (k) => page.field(`fp-set-${k}`);
  const nets = f("internal_nets").value;
  const REFUSED = [
    ["internal_nets", `${nets}\nnot-a-network`, "Internal networks: not a CIDR range: not-a-network"],
    ["internal_nets", `${nets}\n10.1.2.3`, "Internal networks: not a CIDR range: 10.1.2.3"],
    ["sliceEvents", "50000", "Events per Splunk search job must be at least 100,000 (got 50000)"],
    ["approved_sources", "10.30.5.10/32", "Approved sources"],
    ["approved_sources", "not-a-cidr, scanner, SecOps", "Approved sources"],
    ["asset_roles", "10.30.0.0/16", "Asset roles"],
    ["asset_roles", "nowhere, server", "Asset roles"],
    ["outlier_threshold", "1.5", "OUTLIER threshold"],
    ["outlier_threshold", "", "OUTLIER threshold must be filled in"],
    ["min_flows", "", "Minimum flows must be filled in"],
  ];
  for (const [k, text, says] of REFUSED) {
    const saved = f(k).value;
    await type(f(k), text);
    assert.equal(await markedAway(), true, `${k} ${JSON.stringify(text)}: marked`);
    const n = page.calls.filter((c) => c.method === "setConfig").length;
    await click(page.button("Save settings"));
    assert.equal(page.calls.filter((c) => c.method === "setConfig").length, n, `${k} ${JSON.stringify(text)}: not sent`);
    assert.ok(page.toastsOf("error").some((t) => t.startsWith("Settings not saved: ") && t.includes(says)), `${k}: ${page.toasts().join(" | ")}`);
    await type(f(k), saved);
    assert.equal(await markedAway(), false, `${k}: the saved text again`);
  }
  page.close();
});

// The engine keeps any list of strings as Internal networks (config.js keyProblems), such as a bare address that Python's
// ip_network reads as a /32 (a state or a setting kept from the Python tool), while the form refuses every entry that is not
// written as a CIDR range (settingsform.js checkSettingsForm). An edit of such a list that keeps its entries (a blank line,
// a trailing comma) changes nothing Save would send, and Save refuses it: only the refusal marks the tab (the 040h review's
// F2; without counting the networks' refusal, pendingFields gives nothing and the tab is not marked).
test("page: an Internal networks edit Save refuses marks the Settings tab also when it changes nothing Save would send (a stored entry the form refuses)", LIMIT, async () => {
  const { A, B } = await twoTabs({ analysed: false });
  await A.call("setConfig", { cfg: { internal_nets: ["10.0.0.0/8", "192.168.1.1"] } });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  const markedAway = async () => { await page.open("Overview"); const m = marked(); await page.open("Settings"); return m; };
  const nets = () => page.field("fp-set-internal_nets");
  const setConfigs = () => page.calls.filter((c) => c.method === "setConfig").length;
  const refusedOnSave = async (says) => {
    const n = setConfigs();
    await click(page.button("Save settings"));
    assert.equal(setConfigs(), n, "not sent");
    assert.ok(page.toastsOf("error").includes(`Settings not saved: ${says}`), page.toasts().join(" | "));
  };
  const saved = nets().value;
  assert.equal(saved.split(/\s+/).filter(Boolean).join(" "), "10.0.0.0/8 192.168.1.1");
  // a blank line added: the same two entries, one of which the form refuses
  await type(nets(), `${saved}\n`);
  assert.equal(await markedAway(), true, "marked");
  await refusedOnSave("Internal networks: not a CIDR range: 192.168.1.1");
  await type(nets(), saved);
  assert.equal(await markedAway(), false, "the saved text again");
  // another tab stores only the bare address; this page learns it at its next call (the Data tab's SPL card): a trailing comma
  await B.call("setConfig", { cfg: { internal_nets: ["192.168.1.1"] } });
  await page.open("Data & baseline");
  await page.open("Settings");
  assert.equal(nets().value.trim(), "192.168.1.1");
  await type(nets(), "192.168.1.1, ");
  assert.equal(await markedAway(), true, "marked");
  await refusedOnSave("Internal networks: not a CIDR range: 192.168.1.1");
  page.close();
});

test("labels from two tabs: the Anomalies table and an opened session show the stored labels and notes; a label sends the note only when the box was edited", LIMIT, async () => {
  const { A, B } = await twoTabs();
  const [s1, s2] = (await A.call("getRun")).anomalies.map((a) => a.session_id);
  const page = await appPage(A, "overview");
  const stored = async (sid) => { const e = (await B.call("dispositions")).entries[sid]; return e ? { label: e.label, note: e.note } : null; };
  const row = (sid) => findAll(page.root, (el) => el.localName === "tr" && el.getAttribute("class") === "clickable")
    .find((tr) => tr.textContent.includes(sid.split("@")[0]));
  // another tab labels s2 after this page read the labels: the Anomalies table shows it when it is opened
  await B.call("setDisposition", { sessionId: s2, label: "expected", note: "B's note on s2" });
  await page.open("Anomalies");
  assert.equal(row(s2).lastChild.textContent, DISPOSITION_SHORT.expected);
  // and s1, labelled by the other tab while the table was shown: opening it shows its label and note
  await B.call("setDisposition", { sessionId: s1, label: "expected", note: "seen before: the backup job (B)" });
  await click(row(s1));
  await settle(4);
  assert.deepEqual(page.panel(), { pressed: "Expected", note: "seen before: the backup job (B)" });
  // a label chosen with the note box as stored keeps the stored note (an empty box sent "" and erased it)
  await click(page.button("False positive"));
  assert.deepEqual(await stored(s1), { label: "false_positive", note: "seen before: the backup job (B)" });
  // the other tab changes the note while this panel stays open (not read here): a label chosen without editing the box
  // keeps that note too, the box's older text is not sent
  await B.call("setDisposition", { sessionId: s1, label: "expected", note: "B, later" });
  await click(page.button("Unknown"));
  assert.deepEqual(await stored(s1), { label: "unknown", note: "B, later" });
  assert.deepEqual(page.panel(), { pressed: "Unknown", note: "B, later" });
  // an edited box is sent with the label; Save note sends the edited note; Clear removes both and empties the box
  await type(page.noteBox(), "A's note");
  await click(page.button("True positive"));
  assert.deepEqual(await stored(s1), { label: "true_positive", note: "A's note" });
  await type(page.noteBox(), "A's note, checked");
  await click(page.button("Save note"));
  assert.deepEqual(await stored(s1), { label: "true_positive", note: "A's note, checked" });
  await click(page.button("Clear"));
  await settle(4);
  assert.deepEqual([await stored(s1), page.panel()], [null, { pressed: null, note: "" }]);
  assert.deepEqual(await stored(s2), { label: "expected", note: "B's note on s2" });
  page.close();
});

// The panel renders the stored labels read again when a session is opened (and, on the Embedding map, the session opened);
// the note box's state takes the stored note only in an effect, after the paint. A label or Save note in the frame between:
// the box still held its older text (empty, or the session shown before), which counted as edited against the stored note
// shown, and was sent, erasing the note another browser tab had saved.
test("labels from two tabs: in the frame after the labels are read again, the box shows the stored note and a label keeps it", LIMIT, async () => {
  const { A, B } = await twoTabs();
  const [s1] = (await A.call("getRun")).anomalies.map((a) => a.session_id);
  const page = await appPage(A, "anomalies");
  const stored = async (sid) => { const e = (await B.call("dispositions")).entries[sid]; return e ? { label: e.label, note: e.note } : null; };
  const row = (sid) => findAll(page.root, (el) => el.localName === "tr" && el.getAttribute("class") === "clickable")
    .find((tr) => tr.textContent.includes(sid.split("@")[0]));
  // the other tab labels s1 with a note after this page read the labels (when the table was shown)
  await B.call("setDisposition", { sessionId: s1, label: "expected", note: "B's note" });
  // s1 opened: the labels' reply comes after the panel showed s1 without them; released, the page renders it, and its
  // effects have not run yet (in a browser: before the next paint)
  page.holds.add("dispositions");
  await click(row(s1));
  await settle(4);
  assert.deepEqual(page.panel(), { pressed: null, note: "" }, "not read yet");
  page.holds.clear();
  for (const r of page.held.splice(0)) r();
  await microtasks(20);
  // in that frame: what the panel shows, then a label chosen
  const frame = { panel: page.panel(), saveNoteDisabled: page.button("Save note").disabled };
  await click(page.button("False positive"));
  assert.deepEqual(await stored(s1), { label: "false_positive", note: "B's note" }, "B's note kept");
  assert.equal(page.sent("setDisposition").note, undefined);
  assert.deepEqual(frame, { panel: { pressed: "Expected", note: "B's note" }, saveNoteDisabled: true }, "the box shows B's note at once");
  // an edit typed is still sent with a label, and Save note sends the next one
  await type(page.noteBox(), "A's note");
  await click(page.button("True positive"));
  assert.deepEqual(await stored(s1), { label: "true_positive", note: "A's note" });
  await type(page.noteBox(), "A's note, checked");
  await click(page.button("Save note"));
  assert.deepEqual(await stored(s1), { label: "true_positive", note: "A's note, checked" });
  assert.equal(page.button("Save note").disabled, true);
  page.close();
});

test("Anomalies: the score field keeps a decimal point typed while the page renders again", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "anomalies");
  const title = () => find(page.root, (el) => el.localName === "h2" && el.textContent.startsWith("Anomalies (")).textContent;
  const score = () => fieldIn(page.root, "score");
  assert.equal(title(), "Anomalies (3)");
  assert.deepEqual(await type(score(), "2."), ["2", "2"]);
  // a toast (an engine warning) renders the page again while the field shows "2." (the field held the number 2, written
  // back as "2" with the caret at the start: the 5 typed next made 52, and no anomaly was listed)
  A.log("A warning from the engine", "warn");
  await settle(4);
  assert.ok(page.toasts().includes("A warning from the engine"));
  await type(score(), "5", { clear: false });
  assert.deepEqual([score().value, score().shownText, title()], ["2.5", "2.5", "Anomalies (3)"]);
  await type(score(), "3.5");
  assert.equal(title(), "Anomalies (0)");
  // emptied and left, it shows 0
  await type(score(), "");
  await leave(score());
  assert.deepEqual([score().value, title()], ["0", "Anomalies (3)"]);
  page.close();
});

test("Embedding map: opening a session reads the stored labels and notes", LIMIT, async () => {
  const { A, B } = await twoTabs();
  const { h, render, useState, Ctx, MapView } = mapUi;
  const { root } = newPage();
  globalThis.fpCharts = [];
  const engine = { mode: "worker", call: async (m, a = {}) => structuredClone(await A.call(m, structuredClone(a))) };
  const status = await engine.call("status"), run = await engine.call("getRun");
  const d0 = await engine.call("dispositions");
  const Host = () => {
    const [dispositions, setDispositions] = useState(d0);
    const ctx = { engine, env: { inSplunk: false }, status, run, theme: "light", dispositions, toast() {}, openSession() {}, showGraph() {}, setTab() {},
      runOp: (name, args) => engine.call(name, args), busyNow: () => null, refuseBusy: () => false, idle: async () => {}, // no other operation runs (app.jsx's)
      refreshDispositions: async () => { const d = await engine.call("dispositions"); setDispositions(d); return d; } };
    return h(Ctx.Provider, { value: ctx }, h(MapView));
  };
  render(h(Host), root);
  await settle(8);
  const sid = run.anomalies[0].session_id;
  await B.call("setDisposition", { sessionId: sid, label: "expected", note: "B's note" });
  // a click on the session's dot
  const chart = globalThis.fpCharts.at(-1);
  chart.onClick({ value: [0, 0, chart.option.points.findIndex((p) => p.session_id === sid)] });
  await settle(8);
  const pressed = findAll(root, (el) => el.localName === "button" && el.getAttribute("aria-pressed") === "true").map((el) => el.textContent);
  assert.ok(pressed.includes("Expected"));
  assert.equal(find(root, (el) => el.localName === "textarea").value, "B's note");
  render(null, root);
});

// The Embedding map shows another session when its details come (one render; the Anomalies view renders twice in the same
// task, which runs the effects first): in that frame the box held the session shown before.
test("Embedding map: in the frame that first shows another session, the box shows that session's note and a label sends no other session's text", LIMIT, async () => {
  const { A, B } = await twoTabs();
  const { h, render, useState, Ctx, MapView } = mapUi;
  const { root } = newPage();
  globalThis.fpCharts = [];
  const calls = [], holds = new Set(), held = [];
  const engine = { mode: "worker", async call(m, a = {}) {
    calls.push({ method: m, args: structuredClone(a) });
    const r = structuredClone(await A.call(m, structuredClone(a)));
    if (holds.has(m)) await new Promise((res) => held.push(res));
    return r;
  } };
  const status = await engine.call("status"), run = await engine.call("getRun");
  const d0 = await engine.call("dispositions");
  const Host = () => {
    const [dispositions, setDispositions] = useState(d0);
    const ctx = { engine, env: { inSplunk: false }, status, run, theme: "light", dispositions, toast() {}, openSession() {}, showGraph() {}, setTab() {},
      runOp: (name, args) => engine.call(name, args), busyNow: () => null, refuseBusy: () => false, idle: async () => {}, // no other operation runs (app.jsx's)
      refreshDispositions: async () => { const d = await engine.call("dispositions"); setDispositions(d); return d; } };
    return h(Ctx.Provider, { value: ctx }, h(MapView));
  };
  render(h(Host), root);
  await settle(8);
  const [s1, s2, s3] = run.anomalies.map((a) => a.session_id);
  // the other tab labels the three sessions with notes after this page read the labels
  for (const s of [s1, s2, s3]) await B.call("setDisposition", { sessionId: s, label: "expected", note: `B's note on ${s}` });
  const stored = async (sid) => { const e = (await B.call("dispositions")).entries[sid]; return e ? { label: e.label, note: e.note } : null; };
  // a click on the session's dot; inFrame: its details' reply is held, then released and rendered, the effects not run yet
  const open = async (sid, { inFrame = false } = {}) => {
    if (inFrame) holds.add("sessionDetail");
    const chart = globalThis.fpCharts.findLast((c) => c.option?.points);
    chart.onClick({ value: [0, 0, chart.option.points.findIndex((p) => p.session_id === sid)] });
    await settle(4);
    if (inFrame) { holds.clear(); for (const r of held.splice(0)) r(); await microtasks(20); }
  };
  const noteBox = () => find(root, (el) => el.localName === "textarea" && el.getAttribute("aria-label") === "Disposition note");
  const button = (text) => byText(root, "button", text);
  const frame = () => ({ sid: find(root, (el) => el.localName === "h2" && el.getAttribute("class") === "fp-mono")?.textContent,
    pressed: findAll(root, (el) => el.localName === "button" && el.getAttribute("aria-pressed") === "true").map((el) => el.textContent)
      .find((t) => DISPOSITION_LABELS.includes(t)) ?? null, note: noteBox().value, saveNoteDisabled: button("Save note").disabled });
  const sent = () => calls.filter((c) => c.method === "setDisposition").at(-1)?.args;

  await open(s1);
  assert.deepEqual(frame(), { sid: s1, pressed: "Expected", note: `B's note on ${s1}`, saveNoteDisabled: true });
  // s2 opened while s1's box is as stored: a label chosen in the frame that first shows s2 keeps s2's note
  await open(s2, { inFrame: true });
  const f2 = frame();
  await click(button("Unknown"));
  assert.deepEqual(await stored(s2), { label: "unknown", note: `B's note on ${s2}` }, "s1's note not sent to s2");
  assert.equal(sent().note, undefined);
  assert.deepEqual(f2, { sid: s2, pressed: "Expected", note: `B's note on ${s2}`, saveNoteDisabled: true });
  // s3 opened while s2's box holds an edit not saved: the edit is s2's, neither shown nor sent for s3 (opening s3 drops it,
  // as before)
  await type(noteBox(), "A's draft on s2");
  await open(s3, { inFrame: true });
  const f3 = frame();
  await click(button("True positive"));
  assert.deepEqual(await stored(s3), { label: "true_positive", note: `B's note on ${s3}` }, "s2's draft not sent to s3");
  assert.deepEqual(f3, { sid: s3, pressed: "Expected", note: `B's note on ${s3}`, saveNoteDisabled: true });
  assert.deepEqual(await stored(s2), { label: "unknown", note: `B's note on ${s2}` });
  render(null, root);
});

// ---- the page while the engine runs a long operation (fix round 040h) ----
// The engine runs one long operation at a time and refuses every other call but the quick ones meanwhile, "busy with
// detect" (src/worker/host.js call). The page shows the operation's progress box, with Cancel, until it ends (app.jsx
// runOp). Before 040h every runOp call set that one box and cleared it when it ended, its own refused call too: a view
// that lays out or projects when opened (Network graph, Embedding map) replaced detection's box, was refused with a red
// "busy with detect", and then took the box and its Cancel away while detection still ran.

/**
 * Detection held in the engine itself, not only its reply: rpc_detect reports progress as detection does, then waits with
 * the engine busy with it (host.busy "detect") until release(); a cancel (host.cancel: the progress box's Cancel) ends it as
 * a cancelled detection ends (AbortError). held: how many detections have started.
 */
function holdDetect(host) {
  const orig = host.rpc_detect;
  const h = { held: 0, gates: [] };
  host.rpc_detect = async function (args) {
    this.progress("detect", 0, 19, "nearest neighbours");
    h.held++;
    await new Promise((res, rej) => {
      h.gates.push(res);
      this.signal.addEventListener("abort", () => rej(new DOMException("cancelled", "AbortError")), { once: true });
    });
    return orig.call(this, args);
  };
  h.release = async () => { for (const r of h.gates.splice(0)) r(); await settle(12); };
  return h;
}

/**
 * The engine's method held in the engine itself, as holdDetect holds detection: the engine is busy with it (host.busy) until
 * release(), and it then runs as it would have. abortable: a cancel ends it meanwhile (AbortError), as detection, a build or
 * a file load; not: a cancel does nothing, as with a layout or tuning, which run in one step. restore() takes the hold away.
 */
function holdIn(host, method, { abortable = true } = {}) {
  const h = { held: 0, gates: [] };
  host[`rpc_${method}`] = async function (args) {
    h.held++;
    await new Promise((res, rej) => {
      h.gates.push(res);
      if (abortable) this.signal.addEventListener("abort", () => rej(new DOMException("cancelled", "AbortError")), { once: true });
    });
    return EngineHost.prototype[`rpc_${method}`].call(this, args);
  };
  h.release = async () => { for (const r of h.gates.splice(0)) r(); await settle(16); };
  h.restore = () => { delete host[`rpc_${method}`]; };
  // the last release: the hold taken away first, so that a call the release lets the page make is not held
  h.end = async () => { h.restore(); await h.release(); };
  return h;
}

const WAITING_FOR_DETECTION = "Waiting for detection to finish…";
const DETECTION_RUNS = "Detection is still running: try again once it has finished, or cancel it.";

/**
 * The progress box: its title, whether it has its Cancel button, and finishing: true when it says in its place that the
 * operation is in its last step, too late to cancel (null: no box).
 */
const progressBox = (page) => {
  const box = find(page.root, (el) => el.getAttribute("class") === "fp-progress");
  return box && { title: find(box, (el) => el.localName === "b")?.textContent, cancel: !!byText(box, "button", "Cancel"),
    ...(box.textContent.includes(FINISHING) ? { finishing: true } : {}) };
};
const FINISHING = "Finishing: too late to cancel";
const DETECTING = { title: "Detecting anomalies", cancel: true };
// detection in its last step (its triage and saves), or ended in the engine while the page reads the run again: Cancel no
// longer stops it, and the box says so in its place
const DETECTION_FINISHING = { title: "Detecting anomalies", cancel: false, finishing: true };
const DETECTION_FINISHES = "Detection is still running: try again once it has finished.";

test("page: while detection runs, its progress box and Cancel stay as Vector DB, Destinations, Threat IPs, Embedding map and Network graph are opened; the map and the graph wait calmly and load once it has ended or is cancelled", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const hold = holdDetect(A);
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  const text = () => page.root.textContent;
  const graphCounts = () => /\d+ source IPs · \d+ sessions · \d+ peers · \d+ edges/.test(text());
  const mapShown = () => !!find(page.root, (el) => el.getAttribute("data-chart") === "Scatter plot of session embeddings");

  await click(page.button("Analyse"));
  assert.deepEqual([hold.held, A.busy], [1, "detect"], "detection runs in the engine");
  assert.deepEqual(progressBox(page), DETECTING);
  for (const label of ["Vector DB", "Destinations", "Threat IPs", "Embedding map", "Network graph"]) {
    await page.open(label);
    assert.equal(A.busy, "detect", `${label}: detection still runs`);
    assert.deepEqual(progressBox(page), DETECTING, `${label} opened: detection's progress and Cancel stay`);
    assert.deepEqual(page.toasts(), [], `${label} opened: no toast (no error, no warning)`);
    // what each view shows meanwhile: the quick calls' answers, or that it waits
    if (label === "Vector DB") assert.ok(text().includes("Non-zeros / vector"), "Vector DB: its statistics (a quick call)");
    if (label === "Destinations") assert.ok(text().includes("Destinations (") && !text().includes("Loading…"), "Destinations: its table (a quick call)");
    // Threat IPs: its tiles, the source table of the run shown (the three flagged source IPs) and the listed and rare
    // addresses: quick calls, as Destinations' are
    if (label === "Threat IPs") {
      assert.ok(text().includes("Source IPs (3)") && text().includes("Listed and rare addresses (") && !text().includes("Loading…"), "Threat IPs: its tables (quick calls)");
      assert.ok(find(page.root, (el) => hasClass(el, "fp-threat-tiles")), "Threat IPs: its tiles");
    }
    if (label === "Embedding map" || label === "Network graph") assert.ok(text().includes(WAITING_FOR_DETECTION), `${label}: waits`);
  }
  // asked again while it waits (another layout, then Redraw): still one layout, the last one asked for, once detection ends
  await click(page.button("Columns"));
  await click(page.button("Redraw"));
  assert.deepEqual(progressBox(page), DETECTING);
  assert.ok(text().includes(WAITING_FOR_DETECTION));
  // neither layout nor projection was asked of the engine, which refuses them while it detects
  assert.deepEqual([nCalls("graph"), nCalls("embeddingMap")], [0, 0]);
  // detection ends while the graph is shown: the box goes, the graph lays itself out once
  await hold.release();
  assert.equal(progressBox(page), null);
  assert.ok(page.toasts().includes("3 anomalies in 19 sessions"));
  assert.equal(page.selected(), "Network graph");
  assert.equal(nCalls("graph"), 1);
  assert.equal(page.calls.findLast((c) => c.method === "graph").args.layout, "columns");
  assert.ok(graphCounts(), "the graph's layout shown");
  assert.ok(!text().includes(WAITING_FOR_DETECTION));
  assert.deepEqual(page.toastsOf("error"), []);
  // the box is the one runOp shows for its operation: progress the engine reports with none running makes none
  A.emit({ type: "progress", op: "detect", done: 5, total: 19, phase: "nearest neighbours" });
  await settle(4);
  assert.equal(progressBox(page), null, "no box without an operation");

  // the Embedding map shown when detection ends: it projects itself once
  await page.open("Data & baseline");
  await click(page.button("Analyse"));
  await page.open("Embedding map");
  assert.deepEqual(progressBox(page), DETECTING);
  assert.ok(text().includes(WAITING_FOR_DETECTION));
  assert.equal(nCalls("embeddingMap"), 0);
  await hold.release();
  assert.equal(progressBox(page), null);
  assert.deepEqual([nCalls("embeddingMap"), mapShown()], [1, true]);
  assert.deepEqual(page.toastsOf("error"), []);

  // Cancel, pressed while the graph waits: detection is cancelled, and the graph then lays itself out
  await page.open("Data & baseline");
  await click(page.button("Analyse"));
  await page.open("Network graph");
  assert.deepEqual(progressBox(page), DETECTING);
  assert.ok(text().includes(WAITING_FOR_DETECTION));
  const graphs = nCalls("graph");
  await click(byText(find(page.root, (el) => el.getAttribute("class") === "fp-progress"), "button", "Cancel"));
  await settle(12);
  assert.equal(A.busy, null, "detection cancelled");
  assert.equal(progressBox(page), null);
  assert.ok(page.toastsOf("warn").includes("Cancelled"));
  assert.equal(nCalls("graph"), graphs + 1);
  assert.ok(graphCounts());
  assert.deepEqual(page.toastsOf("error"), []);

  // a view's own failure still says so
  page.fails.add("graph");
  await click(page.button("Redraw"));
  assert.ok(page.toastsOf("error").includes("graph failed (test)"));
  assert.equal(progressBox(page), null);
  page.close();
});

// Actions asked for while detection runs: the engine would refuse each ("busy with detect"; those that saved settings
// first failed with no word at all). The page refuses them itself and says why, calmly, and detection's box stays.
test("page: actions asked for while detection runs are refused with a word on why, not sent, and detection's progress and Cancel stay", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const hold = holdDetect(A);
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  // a tune result first, so that Apply (Data & baseline) and Apply suggestion (Vector DB) are shown; Keep current thresholds
  // is shown until the thresholds are applied or kept
  await click(page.button("Auto-tune from baseline"));
  await settle(8);
  assert.ok(page.button("Apply") && page.button("Keep current thresholds"));
  // nothing that would be refused asks to confirm it first (Clear everything, Reset to defaults, Accept as normal)
  const confirms = [];
  globalThis.confirm = (q) => { confirms.push(q); return true; };
  await click(page.button("Analyse"));
  assert.deepEqual(progressBox(page), DETECTING);
  const before = Object.fromEntries(["detect", "setConfig", "resetConfig", "tune", "exportBundle", "clear", "buildBaseline", "loadSplunk", "exportRun", "acceptAsNormal"].map((m) => [m, nCalls(m)]));
  const toastEls = () => findAll(page.root, (el) => (el.getAttribute("class") || "").startsWith("fp-toast "));
  // the press makes a new toast (another element than those shown before), a warning saying why
  const refused = async (what, press) => {
    const shown = new Set(toastEls());
    await press();
    await settle(4);
    assert.deepEqual(progressBox(page), DETECTING, `${what}: detection's progress and Cancel stay`);
    assert.deepEqual(page.toastsOf("error"), [], `${what}: no error`);
    const added = toastEls().filter((el) => !shown.has(el)).map((el) => [el.getAttribute("class"), el.textContent]);
    assert.deepEqual(added, [["fp-toast warn", DETECTION_RUNS]], `${what}: says why`);
  };
  // Data & baseline
  await refused("Analyse again", () => click(page.button("Analyse")));
  await refused("Re-score last run", () => click(page.button("Re-score last run")));
  await refused("Export baseline (.fpvdb)", () => click(page.button("Export baseline (.fpvdb)")));
  await refused("Search Splunk (Detect)", () => click(findAll(page.card("Detect"), (el) => el.localName === "button" && el.textContent === "Search Splunk")[0]));
  await refused("Auto-tune", () => click(page.button("Auto-tune from baseline")));
  await refused("Apply (the suggested thresholds)", () => click(page.button("Apply")));
  await refused("Keep current thresholds", () => click(page.button("Keep current thresholds")));
  // Vector DB
  await page.open("Vector DB");
  await refused("Run tuning", () => click(page.button("Run tuning")));
  await refused("Apply suggestion", () => click(page.button("Apply suggestion")));
  await refused("Export baseline bundle", () => click(page.button("Export baseline bundle")));
  await refused("Clear last run", () => click(page.button("Clear last run")));
  await refused("Clear everything", () => click(page.button("Clear everything")));
  // Settings: an edit Save would send, and Reset to defaults
  await page.open("Settings");
  await type(page.field("fp-set-min_flows"), "7");
  await refused("Save settings", () => click(page.button("Save settings")));
  await refused("Reset to defaults", () => click(page.button("Reset to defaults")));
  assert.equal(page.field("fp-set-min_flows").value, "7", "the edit is kept");
  // Anomalies: the run's export, and a session's Accept as normal (refused before its question, the 040h review's F8)
  await page.open("Anomalies");
  await refused("Export JSON", () => click(page.button("Export JSON")));
  await click(findAll(page.root, (el) => el.localName === "tr" && el.getAttribute("class") === "clickable")[0]);
  await settle(4);
  await refused("Accept as normal", () => click(page.button("Accept as normal")));
  // nothing was sent to the busy engine, nor confirmed first
  for (const [m, n] of Object.entries(before)) assert.equal(nCalls(m), n, `${m} not sent`);
  assert.deepEqual(confirms, []);
  assert.equal(A.busy, "detect");
  // detection ends as it would have: its run, and Save then saves the edit kept
  await hold.release();
  assert.equal(progressBox(page), null);
  assert.ok(page.toasts().includes("3 anomalies in 19 sessions"));
  await page.open("Settings");
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: { min_flows: 7 }, settings: {} });
  // the run's export failing for another reason says so (before, it failed without a word)
  await page.open("Anomalies");
  page.fails.add("exportRun");
  await click(page.button("Export JSON"));
  assert.ok(page.toastsOf("error").includes("exportRun failed (test)"), page.toasts().join(" | "));
  page.close();
});

// ---- the same with the page's other long operations, and calls made outside runOp (the 040h review) ----
const graphCountsIn = (page) => /\d+ source IPs · \d+ sessions · \d+ peers · \d+ edges/.test(page.root.textContent);
const mapShownIn = (page) => !!find(page.root, (el) => el.getAttribute("data-chart") === "Scatter plot of session embeddings");
// the toasts a press makes (other elements than those shown before): [class, text] each
async function newToasts(page, press) {
  const els = () => findAll(page.root, (el) => (el.getAttribute("class") || "").startsWith("fp-toast "));
  const shown = new Set(els());
  await press();
  await settle(4);
  return els().filter((el) => !shown.has(el)).map((el) => [el.getAttribute("class"), el.textContent]);
}
// settles until pred() holds, at most `rounds` times: a UMAP projection takes some hundred milliseconds (the map keeps the
// method last chosen in the page, also in an earlier test: map.jsx cache)
async function settleUntil(pred, rounds = 600) { for (let i = 0; i < rounds && !pred(); i++) await settle(1); }
// the map's method shown chosen (PCA or UMAP)
const mapMethod = (page) => findAll(page.root, (el) => el.localName === "button" && el.getAttribute("aria-pressed") === "true").map((el) => el.textContent).find((t) => t === "PCA" || t === "UMAP");
// the line a graph or map already drawn shows while its next request waits
const waitLine = (page) => find(page.root, (el) => el.localName === "p" && el.getAttribute("role") === "status" && el.textContent.startsWith("Waiting for"))?.textContent ?? null;

// Not only detection: each long operation the page starts keeps its box and Cancel while the two views that run their own
// are opened, they wait for it by its name, and actions asked for meanwhile are refused with its name (the 040h review's F1:
// the tests above hold only detection, and a page that refused or waited only while detection ran passed them)
test("page: while a file load, a baseline build, tuning or a baseline import runs, its progress box and Cancel stay as the Embedding map and Network graph are opened, which wait for it by name and load once it has ended; Re-score, Analyse and Save settings are refused with its name", LIMIT, async () => {
  const { A } = await twoTabs();
  const bundle = (await A.call("exportBundle")).data, baselineFile = sessionsFile(capAggs({ servers: 16, days: 3 }));
  const page = await appPage(A, "data", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  const fileInput = (node, pred = () => true) => find(node, (el) => el.localName === "input" && el.getAttribute("type") === "file" && pred(el));
  const OPS = [
    ["loadFiles", "Data & baseline", () => chooseFiles(fileInput(page.card("Detect")), [new File([JSON.stringify({ format_version: 2, session_params: PARAMS, sessions: LIVE })], "sessions.json")]),
      { title: "Reading files", cancel: true }, "Waiting for the file load to finish…", "The file load is still running: try again once it has finished."],
    // the baseline's data loaded first (not held), then built
    ["buildBaseline", "Data & baseline", async () => { await chooseFiles(fileInput(page.card("Baseline")), [new File([baselineFile.data], baselineFile.name)]); await click(page.button("Build baseline")); },
      { title: "Building baseline", cancel: true }, "Waiting for the baseline build to finish…", "The baseline build is still running: try again once it has finished, or cancel it."],
    ["tune", "Data & baseline", () => click(page.button("Auto-tune from baseline")),
      { title: "Tuning thresholds", cancel: true }, "Waiting for tuning to finish…", "Tuning is still running: try again once it has finished."],
    ["importBundle", "Vector DB", () => chooseFiles(fileInput(page.root, (el) => el.getAttribute("accept") === ".fpvdb"), [new File([bundle], "baseline.fpvdb")]),
      { title: "Importing baseline", cancel: true }, "Waiting for the baseline import to finish…", "The baseline import is still running: try again once it has finished."],
  ];
  for (const [method, tab, start, box, waiting, says] of OPS) {
    const hold = holdIn(A, method);
    await page.open(tab);
    await start();
    assert.deepEqual([A.busy, progressBox(page)], [method, box], `${method}: runs, its box shown`);
    const before = Object.fromEntries(["detect", "setConfig", "graph", "embeddingMap"].map((m) => [m, nCalls(m)]));
    // a long action (runOp), an action that saves settings first and a settings save (refuseBusy): one warning each, naming it
    await page.open("Data & baseline");
    assert.deepEqual(await newToasts(page, () => click(page.button("Re-score last run"))), [["fp-toast warn", says]], `${method}: Re-score last run`);
    assert.deepEqual(await newToasts(page, () => click(page.button("Analyse"))), [["fp-toast warn", says]], `${method}: Analyse`);
    await page.open("Settings");
    const minFlows = page.field("fp-set-min_flows").value;
    await type(page.field("fp-set-min_flows"), "7");
    assert.deepEqual(await newToasts(page, () => click(page.button("Save settings"))), [["fp-toast warn", says]], `${method}: Save settings`);
    await type(page.field("fp-set-min_flows"), minFlows);
    assert.deepEqual(progressBox(page), box, `${method}: its box and Cancel stay`);
    // the map, then the graph: each waits, says for what, asks nothing, and makes no toast
    for (const view of ["Embedding map", "Network graph"]) {
      assert.deepEqual(await newToasts(page, () => page.open(view)), [], `${method}, ${view}: no toast`);
      assert.deepEqual(progressBox(page), box, `${method}, ${view}: its box and Cancel stay`);
      assert.ok(page.root.textContent.includes(waiting), `${method}, ${view}: waits`);
    }
    assert.deepEqual(Object.fromEntries(Object.keys(before).map((m) => [m, nCalls(m)])), before, `${method}: nothing sent meanwhile`);
    // it ends with the graph shown: the box goes, the graph lays itself out once
    await hold.end();
    assert.deepEqual([A.busy, progressBox(page)], [null, null], `${method}: ended`);
    assert.equal(nCalls("graph"), before.graph + 1, `${method}: one layout once it has ended`);
    assert.ok(graphCountsIn(page) && !page.root.textContent.includes("Waiting for"), `${method}: the graph shown`);
    assert.deepEqual(page.toastsOf("error"), [], `${method}: no error`);
  }
  page.close();
});

// A graph or a map already drawn, asked for again while its own operation still runs (a large layout, a UMAP projection):
// the one drawn stays, with a line saying the next waits, and the last request then runs (the 040h review's F1: no test read
// that line)
test("page: a Network graph or Embedding map already drawn says it waits while its own operation runs, and is drawn with the last request once it has ended", LIMIT, async () => {
  const { A } = await twoTabs();
  let page = await appPage(A, "graph", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  const last = (m) => page.calls.findLast((c) => c.method === m).args;
  assert.deepEqual([nCalls("graph"), graphCountsIn(page)], [1, true], "laid out when opened");
  let hold = holdIn(A, "graph", { abortable: false });
  await click(page.button("Redraw"));
  assert.deepEqual(progressBox(page), { title: "Laying out graph", cancel: true });
  await click(page.button("Columns"));
  assert.deepEqual([waitLine(page), graphCountsIn(page), nCalls("graph")], ["Waiting for the graph layout to finish…", true, 2]);
  await hold.end();
  assert.deepEqual([nCalls("graph"), last("graph").layout, waitLine(page), graphCountsIn(page)], [3, "columns", null, true]);
  page.close();

  page = await appPage(A, "map", { ui: pageUi });
  await settleUntil(() => mapShownIn(page));
  assert.deepEqual([nCalls("embeddingMap"), mapShownIn(page)], [1, true], "projected when opened");
  const [other, otherMethod] = mapMethod(page) === "UMAP" ? ["PCA", "pca"] : ["UMAP", "umap"];
  hold = holdIn(A, "embeddingMap", { abortable: false });
  await click(page.button("Recompute"));
  assert.deepEqual(progressBox(page), { title: "Projecting embeddings", cancel: true });
  await click(page.button(other));
  assert.deepEqual([waitLine(page), mapShownIn(page), nCalls("embeddingMap")], ["Waiting for the embedding map to finish…", true, 2]);
  await hold.end();
  await settleUntil(() => !progressBox(page));
  assert.deepEqual([nCalls("embeddingMap"), last("embeddingMap").method, waitLine(page), mapShownIn(page)], [3, otherMethod, null, true]);
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

// A long call the page makes outside runOp (the run's export, a settings save) shows no box, but the engine is as busy with
// it as with any other: the page knows it while the engine runs it (app.jsx pageEngine), so the graph opened meanwhile waits
// for it by name and then lays out, and Analyse is refused with a word (the 040h review's F3: the graph got a red "busy with
// exportRun" and stayed at "Laying out…", and Analyse failed without a word). A save the engine refuses before Analyse or a
// Splunk search says so, and nothing else is sent (before, an unhandled rejection).
test("page: while the run's export or a settings save runs in the engine, the Network graph waits for it by name and then lays out, and Analyse is refused with a word; the save's read of the run waits for the layout; a save refused before Analyse or a Splunk search says so", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "anomalies", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  let hold = holdIn(A, "exportRun");
  await click(page.button("Export JSON"));
  assert.equal(A.busy, "exportRun");
  await page.open("Data & baseline");
  const sent = { setConfig: nCalls("setConfig"), detect: nCalls("detect") };
  assert.deepEqual(await newToasts(page, () => click(page.button("Analyse"))),
    [["fp-toast warn", "The run's export is still running: try again once it has finished."]]);
  assert.deepEqual({ setConfig: nCalls("setConfig"), detect: nCalls("detect") }, sent, "Analyse: nothing sent");
  assert.deepEqual(await newToasts(page, () => page.open("Network graph")), [], "the graph opened: no toast");
  assert.deepEqual([progressBox(page), nCalls("graph")], [null, 0]);
  assert.ok(page.root.textContent.includes("Waiting for the run's export to finish…"));
  await hold.end();
  assert.deepEqual([A.busy, nCalls("graph"), graphCountsIn(page)], [null, 1, true], "laid out once the export has ended");
  assert.deepEqual(page.toastsOf("error"), []);

  // a settings save held in the engine: the graph opened meanwhile waits for it, then lays out; the save ends as it would have
  hold = holdIn(A, "setConfig");
  await page.open("Settings");
  await type(page.field("fp-set-min_flows"), "7");
  await click(page.button("Save settings"));
  assert.equal(A.busy, "setConfig");
  assert.deepEqual(await newToasts(page, () => page.open("Network graph")), [], "the graph opened: no toast");
  assert.ok(page.root.textContent.includes("Waiting for the settings save to finish…"));
  assert.equal(nCalls("graph"), 1);
  // the layout the graph then asks for held in the engine too: the save's own read of the run after it (refresh's getRun)
  // waits for the layout, and is sent once it has ended, not refused ("busy with graph": the save then never said it was saved)
  const layout = holdIn(A, "graph", { abortable: false });
  const reads = nCalls("getRun");
  await hold.end();
  assert.deepEqual([A.busy, nCalls("graph"), nCalls("getRun")], ["graph", 2, reads], "the layout runs; the read of the run waits");
  assert.deepEqual([page.toasts().includes("Settings saved"), page.toastsOf("error")], [false, []]);
  await layout.end();
  await settle(8);
  assert.deepEqual([A.busy, nCalls("graph"), nCalls("getRun"), graphCountsIn(page)], [null, 2, reads + 1, true]);
  assert.ok(page.toasts().includes("Settings saved"), page.toasts().join(" | "));
  assert.deepEqual(page.toastsOf("error"), []);
  assert.equal(A.cfg.min_flows, 7);

  // the engine refuses the save that comes first: said, and neither detection nor the search is sent
  await page.open("Data & baseline");
  page.fails.add("setConfig");
  assert.deepEqual(await newToasts(page, () => click(page.button("Analyse"))), [["fp-toast error", "setConfig failed (test)"]]);
  page.fails.add("setConfig");
  assert.deepEqual(await newToasts(page, () => click(findAll(page.card("Detect"), (el) => el.localName === "button" && el.textContent === "Search Splunk")[0])),
    [["fp-toast error", "setConfig failed (test)"]]);
  assert.deepEqual([nCalls("detect"), nCalls("loadSplunk")], [0, 0]);
  page.close();
});

// A view's request that waited for Clear last run or Clear everything: once the clear has ended there is nothing to draw, the
// view says so and asks nothing (the 040h review's F4: the layout or projection was asked all the same, and the engine's
// refusal shown, "run a detection first"); the box names the clear
test("page: a Network graph or Embedding map that waited for Clear last run or Clear everything asks for nothing once there is nothing to draw", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "vdb", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  const hold = holdIn(A, "clear", { abortable: false });
  const box = { title: "Clearing local data", cancel: true };
  await click(page.button("Clear last run"));
  assert.deepEqual(progressBox(page), box);
  await page.open("Network graph");
  assert.ok(page.root.textContent.includes("Waiting for clearing the local data to finish…"));
  await hold.release();
  assert.ok(page.root.textContent.includes("No detection run yet"));
  assert.equal(nCalls("graph"), 0);
  assert.ok(page.toasts().includes("Last run cleared"));
  assert.deepEqual(page.toastsOf("error"), []);
  // Clear everything, the Embedding map waiting (the baseline is still there when it opens)
  await page.open("Vector DB");
  await click(page.button("Clear everything"));
  assert.deepEqual(progressBox(page), box);
  await page.open("Embedding map");
  assert.ok(page.root.textContent.includes("Waiting for clearing the local data to finish…"));
  await hold.end();
  await settle(8);
  assert.ok(page.root.textContent.includes("Nothing to map yet"));
  assert.equal(nCalls("embeddingMap"), 0);
  assert.ok(page.toasts().includes("Local database cleared"), page.toasts().join(" | "));
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

// The Embedding map keeps its last projection between visits (map.jsx cache) and shows it at once when its tab is opened
// again for the same baseline and run. Opened while detection runs, that is still the stored run; once detection has stored
// another, the map is drawn again (the 040h review's F5: it kept the earlier run's sessions). One session accepted as normal
// on the map (one more baseline session) does not draw it again.
test("page: an Embedding map kept from an earlier visit, shown while detection runs, is drawn again once detection has stored another run; a session accepted as normal does not draw it again", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "map", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  await settleUntil(() => mapShownIn(page));
  assert.deepEqual([nCalls("embeddingMap"), mapShownIn(page)], [1, true]);
  const runAt = A.run.at;
  await page.open("Data & baseline");
  const hold = holdDetect(A);
  await new Promise((r) => setTimeout(r, 5)); // the next run's time differs from this one's
  await click(page.button("Analyse"));
  await page.open("Embedding map");
  assert.deepEqual([nCalls("embeddingMap"), mapShownIn(page)], [1, true], "the map kept is shown, nothing asked");
  await hold.release();
  await settleUntil(() => nCalls("embeddingMap") === 2 && !progressBox(page));
  assert.notEqual(A.run.at, runAt);
  assert.deepEqual([nCalls("embeddingMap"), mapShownIn(page)], [2, true], "drawn again for the run stored");
  // a session accepted as normal from its dot
  const sid = A.run.anomalies[0].session_id;
  const chart = globalThis.fpCharts.findLast((c) => c.option?.points);
  chart.onClick({ value: [0, 0, chart.option.points.findIndex((p) => p.session_id === sid)] });
  await settle(6);
  await click(page.button("Accept as normal"));
  await settle(8);
  assert.equal(nCalls("acceptAsNormal"), 1);
  assert.ok(page.toasts().includes(`Added ${sid} to the baseline as normal behaviour.`), page.toasts().join(" | "));
  assert.deepEqual([nCalls("embeddingMap"), mapShownIn(page)], [2, true], "not drawn again");
  page.close();
});

// The page loaded on the Embedding map's tab with a run stored: it reads the status, then the run, and the map is projected
// once (the 040h review's F6: twice, the second request queued behind the first); loaded again, the map kept is shown at once
test("page: loaded on the Embedding map with a run stored, the map is projected once; loaded again, the map kept is shown and nothing is asked", LIMIT, async () => {
  const { A } = await twoTabs();
  for (const [load, n] of [["first", 1], ["again", 0]]) {
    const page = await appPage(A, "map", { ui: pageUi });
    await settleUntil(() => mapShownIn(page) && !progressBox(page));
    await settle(12);
    assert.deepEqual([page.calls.filter((c) => c.method === "embeddingMap").length, mapShownIn(page)], [n, true], load);
    page.close();
  }
});

// The progress box's Cancel stops an operation only where the engine lets a cancel in between its steps (busy.js CANCELS):
// detection and a baseline build do, a graph layout and tuning run in one step and do not. The refusal's words offer Cancel
// only where it stops the operation (the 040h review's F7: they offered it while a graph layout ran), and not once one of
// those is in its last step, which Cancel no longer stops (fix round 040i; rendered below, "...in its last step...")
test("page: the words refusing an action offer Cancel for detection and a baseline build, which a cancel stops, not for a graph layout, tuning, a PCA projection or a sessions file's load, which it does not stop", LIMIT, async () => {
  const { A } = await twoTabs();
  const cancelled = (method, args) => { const p = A.call(method, args); A.cancel(); return p.then(() => false, (e) => e.name === "AbortError"); };
  // a load of a sessions file and a PCA projection are not stopped either (a load of logs and a UMAP projection are: the words
  // offer Cancel for neither, busy.js CANCELS)
  const sessionsLoad = await cancelled("loadFiles", { purpose: "baseline", files: [sessionsFile(capAggs({ servers: 16, days: 3 }))] }); // a build needs its data
  assert.deepEqual({ graph: await cancelled("graph", { scope: "all" }), tune: await cancelled("tune", {}), detect: await cancelled("detect", {}),
    pca: await cancelled("embeddingMap", { method: "pca", maxBaseline: 3000, maxLive: 6000, k: 15 }), sessionsLoad,
    buildBaseline: await cancelled("buildBaseline", { mode: "replace" }) }, { graph: false, tune: false, detect: true, pca: false, sessionsLoad: false, buildBaseline: true });
  const NAMES = ["detect", "buildBaseline", "loadSplunk", "graph", "tune", "embeddingMap", "loadFiles", "importBundle", "exportRun", "setConfig"];
  assert.deepEqual(NAMES.map((m) => busyText(m, true)), NAMES.map((m) => busyText(m).replace(", or cancel it.", ".")), "in its last step: no Cancel offered");
  assert.deepEqual(NAMES.map((m) => busyText(m)), [
    "Detection is still running: try again once it has finished, or cancel it.",
    "The baseline build is still running: try again once it has finished, or cancel it.",
    "The Splunk search is still running: try again once it has finished, or cancel it.",
    "The graph layout is still running: try again once it has finished.",
    "Tuning is still running: try again once it has finished.",
    "The embedding map is still running: try again once it has finished.",
    "The file load is still running: try again once it has finished.",
    "The baseline import is still running: try again once it has finished.",
    "The run's export is still running: try again once it has finished.",
    "The settings save is still running: try again once it has finished.",
  ]);
  // rendered: a layout runs (held in the engine, as a large one runs), Re-score pressed
  const page = await appPage(A, "graph", { ui: pageUi });
  const hold = holdIn(A, "graph", { abortable: false });
  await click(page.button("Redraw"));
  await page.open("Data & baseline");
  assert.deepEqual(await newToasts(page, () => click(page.button("Re-score last run"))),
    [["fp-toast warn", "The graph layout is still running: try again once it has finished."]]);
  await hold.end();
  page.close();
});

// ---- fix round 040i: a Cancel during the last step of a Splunk search, a baseline build or detection ----
// The engine lets a cancel in between the steps of these three, and no more once one is in its last step: the assembly of the
// sessions the searches returned, or the save of its result (the new baseline; the learned sessions and the run), which a
// cancel must never leave half done (src/worker/host.js lastStep). The engine says when one enters it (a progress event,
// final): the box then shows "Finishing: too late to cancel" in place of Cancel, and the words refusing an action no longer
// offer Cancel. A Cancel pressed before the page knew (the engine's word still on its way, as a worker's message can be)
// does not stop it: the page says so once it has ended (busy.js lateCancelText). Before, the box offered Cancel to the end,
// the words said Cancel always stops these, and a Cancel pressed during a save was followed by "Baseline built" without a word.

/**
 * Holds `host`'s saves of the collection `name` ("baseline", "live") at their last write, the switch of the store to the new
 * data (its manifest: src/vdb/db.js commit), until end(): the save is under way, its new vectors and documents written.
 */
function holdSave(host, name) {
  const backend = host.db.backend, cas = backend.cas;
  const h = { held: 0, gates: [] };
  backend.cas = async function (key, ...rest) {
    if (key === `collection:${name}`) { h.held++; await new Promise((r) => h.gates.push(r)); }
    return cas.call(this, key, ...rest);
  };
  h.end = async () => { backend.cas = cas; for (const r of h.gates.splice(0)) r(); await settle(8); };
  return h;
}
/** What a tab opened now reads from `host`'s store: the baseline (vectors, documents, its count) and the run. */
async function storeOf(host) {
  const C = new EngineHost(() => {}, { openDb: async () => new VectorDB(host.db.backend) });
  await C.call("init", { dbName: "forms" });
  const ids = [...C.baseline.rowOfSession.keys()];
  const docs = ids.length ? (await C.db.getDocs("baseline", ids)).filter(Boolean).length : 0;
  return { baseline: C.baseline.size, docs, counted: C.baselineInfo?.sessions ?? null,
    run: C.run && { at: C.run.at, sessions: C.run.sessions, learned: C.run.learned, vectors: C.live?.size ?? null } };
}
/** The engine's words to the page (its events) held until deliver(), as a worker's messages can still be on their way. */
function lateWords(host) {
  const deliver = host.emit, queued = [];
  host.emit = (ev) => queued.push(ev);
  return { async deliver() { host.emit = deliver; for (const ev of queued.splice(0)) deliver(ev); await settle(4); } };
}
const BUILD_FINISHING = { title: "Building baseline", cancel: false, finishing: true };
const tooLate = (noun) => `Too late to cancel: ${noun} was already finishing, and has ended. Its result is kept.`;

test("page: a baseline build and detection in their last step, their saves, show Finishing: too late to cancel in place of Cancel, the words refusing an action no longer offer Cancel, and what is stored is whole and new", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const before = await storeOf(A);
  assert.deepEqual({ ...before, run: { ...before.run, at: 0 } }, { baseline: 96, docs: 96, counted: 96, run: { at: 0, sessions: 19, learned: 0, vectors: 19 } });
  // detection with learning: its first save (the learned sessions, into the baseline) under way
  await toggle(find(page.card("Detect"), (el) => el.getAttribute("type") === "checkbox" && el.parentNode.textContent.includes("fold clean sessions")));
  const learned = holdSave(A, "baseline");
  await click(page.button("Analyse"));
  await settleUntil(() => learned.held === 1);
  assert.deepEqual([A.busy, progressBox(page)], ["detect", DETECTION_FINISHING]);
  assert.deepEqual(await newToasts(page, () => click(page.button("Re-score last run"))), [["fp-toast warn", DETECTION_FINISHES]]);
  await learned.end();
  await settleUntil(() => !progressBox(page));
  const detected = await storeOf(A);
  assert.deepEqual({ ...detected, run: { ...detected.run, at: 0 } }, { baseline: 112, docs: 112, counted: 112, run: { at: 0, sessions: 19, learned: 16, vectors: 19 } },
    "both saves: the 16 clean sessions learned, and the run that says so");
  assert.ok(detected.run.at > before.run.at, "a new run");
  // a build of 80 sessions, its save under way
  const f = sessionsFile(capAggs({ servers: 20, days: 2 }));
  await page.open("Data & baseline"); // Analyse showed the run
  await chooseFiles(find(page.card("Baseline"), (el) => el.localName === "input" && el.getAttribute("type") === "file"), [new File([f.data], f.name)]);
  await settle(8);
  const save = holdSave(A, "baseline");
  await click(page.button("Build baseline"));
  await settleUntil(() => save.held === 1);
  assert.deepEqual([A.busy, progressBox(page)], ["buildBaseline", BUILD_FINISHING]);
  assert.ok(page.root.textContent.includes("saving to IndexedDB · 80 / 80"));
  assert.deepEqual(await newToasts(page, () => click(page.button("Analyse"))), [["fp-toast warn", "The baseline build is still running: try again once it has finished."]]);
  await save.end();
  await settleUntil(() => !progressBox(page));
  assert.ok(page.toasts().includes("Baseline built"), page.toasts().join(" | "));
  assert.deepEqual(await storeOf(A), { baseline: 80, docs: 80, counted: 80, run: detected.run }, "the new baseline, whole; the run kept");
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

test("page: Cancel pressed while a Splunk search, a baseline build or detection was already in its last step, before the page knew: it ends all the same, the page says it was too late, and its result is kept whole", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const cancel = () => click(byText(find(page.root, (el) => el.getAttribute("class") === "fp-progress"), "button", "Cancel"));
  const before = await storeOf(A);
  // detection: its run's save under way, the engine's word that it is in its last step not yet at the page
  let save = holdSave(A, "live"), words = lateWords(A);
  await click(page.button("Analyse"));
  await settleUntil(() => save.held === 1);
  assert.deepEqual([A.busy, progressBox(page)], ["detect", DETECTING], "the page does not know yet: it offers Cancel");
  await cancel();
  await words.deliver();
  assert.deepEqual(progressBox(page), DETECTION_FINISHING);
  await save.end();
  await settleUntil(() => !progressBox(page));
  assert.deepEqual(page.toastsOf("warn"), [tooLate("detection")]);
  assert.ok(page.toasts().includes("3 anomalies in 19 sessions"), page.toasts().join(" | "));
  const detected = await storeOf(A);
  assert.deepEqual([detected.baseline, detected.docs, detected.counted, detected.run.sessions, detected.run.vectors], [96, 96, 96, 19, 19]);
  assert.ok(detected.run.at > before.run.at, "the new run, stored whole");
  // a baseline build of 80 sessions: its save under way
  const f = sessionsFile(capAggs({ servers: 20, days: 2 }));
  await page.open("Data & baseline"); // Analyse showed the run
  await chooseFiles(find(page.card("Baseline"), (el) => el.localName === "input" && el.getAttribute("type") === "file"), [new File([f.data], f.name)]);
  await settle(8);
  save = holdSave(A, "baseline"); words = lateWords(A);
  await click(page.button("Build baseline"));
  await settleUntil(() => save.held === 1);
  assert.deepEqual(progressBox(page), { title: "Building baseline", cancel: true });
  await cancel();
  await words.deliver();
  await save.end();
  await settleUntil(() => !progressBox(page));
  assert.deepEqual(page.toastsOf("warn").slice(-1), [tooLate("the baseline build")]);
  assert.ok(page.toasts().includes("Baseline built"), page.toasts().join(" | "));
  assert.deepEqual(await storeOf(A), { baseline: 80, docs: 80, counted: 80, run: detected.run });
  // a Splunk search: the engine has assembled its sessions, its reply is on its way
  const fields = ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"];
  const rows = Array.from({ length: 12 }, (_, i) => [`10.1.1.${i + 1}`, 1_800_000_000 + i * 60, 1_800_000_004 + i * 60, 5, 0, 1, "10.0.0.1", "53/udp", 5, 0, 100, 200, 1_800_000_000 + i * 60, 1_800_000_004 + i * 60, 1, 0]);
  A.splunk = { parseTimes: async () => [0, 0], run: async (spl, { onPage }) => {
    onPage({ fields, columns: fields.map((_, j) => rows.map((r) => r[j])) });
    return { sid: "S1", results: rows.length, warnings: [], status: { scanCount: 1000 } };
  } };
  page.holds.add("loadSplunk");
  words = lateWords(A);
  await page.open("Data & baseline");
  await click(byText(page.card("Detect"), "button", "Search Splunk"));
  await settleUntil(() => page.held.length === 1);
  assert.deepEqual([A.busy, progressBox(page)], [null, { title: "Running Splunk search", cancel: true }], "ended in the engine; the page does not know yet");
  await cancel();
  await words.deliver();
  await page.release();
  await settleUntil(() => !progressBox(page));
  assert.deepEqual(page.toastsOf("warn").slice(-1), [tooLate("the Splunk search")]);
  assert.ok(page.toasts().includes("Loaded 12 sessions from Splunk"), page.toasts().join(" | "));
  assert.equal(A.datasets.live.aggs.length, 12, "the search's sessions are kept");
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

// ---- the fix040i audit's section C: its mutations A4 and A9 passed every rendered test ----

/**
 * A Splunk client for `host` that answers one search of 12 sessions (12 source IPs, one session each), its job held
 * until release(): while it is held the job runs (a progress event), and a cancel ends it (AbortError), as the engine's
 * own client does (src/splunk/rest.js). held: how many searches have started.
 */
function heldSplunk(host) {
  const fields = ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"];
  const rows = Array.from({ length: 12 }, (_, i) => [`10.1.1.${i + 1}`, 1_800_000_000 + i * 60, 1_800_000_004 + i * 60, 5, 0, 1, "10.0.0.1", "53/udp", 5, 0, 100, 200, 1_800_000_000 + i * 60, 1_800_000_004 + i * 60, 1, 0]);
  const h = { held: 0, gates: [] };
  host.splunk = { parseTimes: async () => [0, 0], run: async (spl, { onPage, onProgress, signal }) => {
    // the threat-intel contacts search (WP9), the live load's job after the edge job: answered at once, with no rows
    if (/fp_out=/.test(spl)) return { sid: "C1", results: 0, warnings: [], status: { scanCount: 0, messages: [] } };
    onProgress({ state: "RUNNING", progress: 0.5, scanned: 1000 });
    h.held++;
    await new Promise((res, rej) => {
      h.gates.push(res);
      signal.addEventListener("abort", () => rej(new DOMException("cancelled", "AbortError")), { once: true });
    });
    onPage({ fields, columns: fields.map((_, j) => rows.map((r) => r[j])) });
    return { sid: "S1", results: rows.length, warnings: [], status: { scanCount: 1000 } };
  } };
  h.release = async () => { for (const r of h.gates.splice(0)) r(); await settle(4); };
  return h;
}

// A4: the Splunk load's last step, the assembly of the sessions its searches returned, sent as an ordinary progress event
// (no final): only host.test.mjs caught it. Here the page shows it. That step runs in one go in the engine (src/worker/host.js
// rpc_loadSplunk, after lastStep), so the page gets the engine's word that the load is in it, and then its reply; the reply
// is held here, as a worker's message can still be on its way. Until then the box says Finishing in place of Cancel, and the
// words refusing an action no longer offer Cancel; while the search's job runs, both still offer it.
test("page: a Splunk search in its last step, the assembly of the sessions it found, shows Finishing: too late to cancel in place of Cancel, and the words refusing an action no longer offer Cancel", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  const job = heldSplunk(A);
  await click(byText(page.card("Detect"), "button", "Search Splunk"));
  await settleUntil(() => job.held === 1);
  assert.deepEqual([A.busy, progressBox(page)], ["loadSplunk", { title: "Running Splunk search", cancel: true }], "the search's job runs: Cancel stops it");
  assert.deepEqual(await newToasts(page, () => click(page.button("Re-score last run"))),
    [["fp-toast warn", "The Splunk search is still running: try again once it has finished, or cancel it."]]);
  // the job has ended: the engine assembles the sessions (its last step) and replies; the reply is on its way
  page.holds.add("loadSplunk");
  await job.release();
  await settleUntil(() => page.held.length === 1);
  assert.deepEqual([A.busy, progressBox(page)], [null, { title: "Running Splunk search", cancel: false, finishing: true }], "in its last step: Finishing, no Cancel");
  assert.ok(page.root.textContent.includes("assembling sessions · 100 / 100"), page.root.textContent.slice(-300));
  const detects = nCalls("detect");
  assert.deepEqual(await newToasts(page, () => click(page.button("Re-score last run"))),
    [["fp-toast warn", "The Splunk search is still running: try again once it has finished."]]);
  assert.equal(nCalls("detect"), detects, "refused, not sent");
  await page.release();
  await settleUntil(() => !progressBox(page));
  assert.ok(page.toasts().includes("Loaded 12 sessions from Splunk"), page.toasts().join(" | "));
  assert.deepEqual(page.toasts().filter((t) => /^(Too late|Not cancelled|Cancelled)/.test(t)), [], "no Cancel was pressed");
  assert.equal(A.datasets.live.aggs.length, 12);
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

// A9: the box's final state taken from the latest progress event alone. No progress event follows the final one today, so
// nothing showed it; one that did (a save in the last step that reports how far it has got, say) brought Cancel back to a
// box whose operation Cancel no longer stops. Here the engine reports detection's progress again while the run's save is
// under way: the box shows the new progress, and keeps Finishing, with no Cancel.
test("page: a progress event that follows the one saying detection is in its last step updates the box, which keeps Finishing: too late to cancel and brings no Cancel back", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const before = await storeOf(A);
  const save = holdSave(A, "live");
  await click(page.button("Analyse"));
  await settleUntil(() => save.held === 1);
  assert.deepEqual([A.busy, progressBox(page)], ["detect", DETECTION_FINISHING]);
  assert.ok(page.root.textContent.includes("triage and saving the run · 19 / 19"), page.root.textContent.slice(-300));
  // the engine's word after the final one (not final)
  A.progress("detect", 7, 19, "writing the run");
  await settle(4);
  assert.ok(page.root.textContent.includes("writing the run · 7 / 19"), "the box shows the later event");
  assert.deepEqual(progressBox(page), DETECTION_FINISHING, "still Finishing, no Cancel");
  assert.deepEqual(await newToasts(page, () => click(page.button("Re-score last run"))), [["fp-toast warn", DETECTION_FINISHES]]);
  await save.end();
  await settleUntil(() => !progressBox(page));
  assert.ok(page.toasts().includes("3 anomalies in 19 sessions"), page.toasts().join(" | "));
  assert.deepEqual(page.toasts().filter((t) => /^(Too late|Not cancelled|Cancelled)/.test(t)), []);
  const after = await storeOf(A);
  assert.deepEqual([after.baseline, after.docs, after.run.sessions, after.run.vectors], [96, 96, 19, 19]);
  assert.ok(after.run.at > before.run.at, "the new run, stored whole");
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

// Once the engine has ended an operation, Cancel no longer stops anything while the page reads the status and the run again
// (runOp's refresh): the box says so for every operation, also one with no last step of its own. And a Cancel pressed on one
// that Cancel does not stop (a sessions file's load) is answered once it has ended.
test("page: once the engine has ended an operation (a sessions file's load), its box shows Finishing while the page reads the run again; a Cancel pressed while it ran, which does not stop it, is answered", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const load = holdIn(A, "loadFiles", { abortable: false });
  const f = sessionsFile(capAggs({ servers: 20, days: 2 }));
  await chooseFiles(find(page.card("Baseline"), (el) => el.localName === "input" && el.getAttribute("type") === "file"), [new File([f.data], f.name)]);
  await settleUntil(() => load.held === 1);
  assert.deepEqual([A.busy, progressBox(page)], ["loadFiles", { title: "Reading files", cancel: true }]);
  await click(byText(find(page.root, (el) => el.getAttribute("class") === "fp-progress"), "button", "Cancel"));
  const read = holdIn(A, "getRun");
  await load.end();
  await settleUntil(() => read.held === 1);
  assert.deepEqual([A.busy, progressBox(page)], ["getRun", { title: "Reading files", cancel: false, finishing: true }], "ended in the engine; the page reads the run again");
  assert.deepEqual(page.toastsOf("warn"), ["Not cancelled: the file load could not be stopped, and has ended."]);
  await read.end();
  await settleUntil(() => !progressBox(page));
  assert.ok(page.toasts().includes("Loaded 80 sessions"), page.toasts().join(" | "));
  assert.equal(A.datasets.baseline.aggs.length, 80);
  page.close();
});

// ---- the fix040h audit's item 3: its mutations X01, X05, X06, X14 and X22 passed every test ----

// A view whose request waited for one operation, and then finds that another started first, waits again without a word
// (X01: runOp toasted its refusal also for a view that waits). Analyse saves the learn box (a settings save) before
// detection: the graph opened during that save waits for it; when the save ends, Analyse's detection starts first, the
// graph's layout is refused, and the graph waits for detection, calmly, then lays out once.
test("page: a view that waited for Analyse's settings save, and finds detection started first, waits for detection without a word, then lays out once", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  const save = holdIn(A, "setConfig");
  await click(page.button("Analyse"));
  assert.equal(A.busy, "setConfig");
  assert.deepEqual(await newToasts(page, () => page.open("Network graph")), [], "the graph opened: no toast");
  assert.ok(page.root.textContent.includes("Waiting for the settings save to finish…"));
  const det = holdIn(A, "detect");
  const graphs = nCalls("graph");
  await save.end();
  assert.deepEqual([A.busy, nCalls("detect"), nCalls("graph")], ["detect", 1, graphs], "detection started first; no layout asked of the engine");
  assert.deepEqual(progressBox(page), DETECTING);
  assert.ok(page.root.textContent.includes(WAITING_FOR_DETECTION), "the graph now waits for detection");
  assert.deepEqual([page.toastsOf("warn"), page.toastsOf("error")], [[], []], "the graph's refused request said nothing");
  await det.end();
  await settle(8);
  assert.deepEqual([A.busy, nCalls("graph"), graphCountsIn(page)], [null, graphs + 1, true], "laid out once, after detection");
  assert.deepEqual(page.toasts(), ["3 anomalies in 19 sessions"]);
  page.close();
});

// The page sends its long calls to the engine one at a time (app.jsx pageEngine): a call made while another runs waits for
// it, and two or more that wait go one after the other, not together once the running one ends (X05: the page waited only
// once, so the second waiting call went with the first, and the engine refused it, "busy with ..."). No button sends two
// such calls at once (runOp and refuseBusy refuse them first): the page's engine is called here as its views call it.
test("page: long calls made through the page's engine while one runs wait for it, and then go to the engine one at a time", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "overview");
  const ctx = globalThis.fpPageCtx;
  assert.equal(typeof ctx?.engine?.call, "function", "the page's context, from its Overview placeholder");
  const from = page.calls.length; // the page's own calls when it loaded (its read of the status and the run) left out
  const sent = () => page.calls.slice(from).map((c) => c.method).filter((m) => ["exportRun", "getRun", "exportBundle"].includes(m));
  const holds = { exportRun: holdIn(A, "exportRun"), getRun: holdIn(A, "getRun"), exportBundle: holdIn(A, "exportBundle") };
  const ended = [];
  const call = (m, args) => ctx.engine.call(m, args).then((r) => { ended.push([m, "ok", ctx.busyNow()]); return r; }, (e) => { ended.push([m, e.message]); });
  const calls = [call("exportRun", { format: "json" }), call("getRun"), call("exportBundle")];
  await settle(4);
  assert.deepEqual([A.busy, sent(), ctx.busyNow()], ["exportRun", ["exportRun"], "exportRun"], "the first runs; the two others wait, not sent");
  await holds.exportRun.end();
  assert.deepEqual([A.busy, sent(), ended], ["getRun", ["exportRun", "getRun"], [["exportRun", "ok", "getRun"]]], "the export ended: the read of the run alone goes");
  await holds.getRun.end();
  assert.deepEqual([A.busy, sent()], ["exportBundle", ["exportRun", "getRun", "exportBundle"]], "then the baseline export");
  await holds.exportBundle.end();
  const [run, , bundle] = await Promise.all(calls);
  assert.deepEqual(ended.map(([m, how]) => [m, how]), [["exportRun", "ok"], ["getRun", "ok"], ["exportBundle", "ok"]], "none refused");
  assert.ok(typeof run?.text === "string" && bundle?.data instanceof ArrayBuffer);
  assert.deepEqual([A.busy, ctx.busyNow()], [null, null]);
  page.close();
});

// After detection, runOp reads the status and the run again before it takes its progress box away: until then the
// operation running is still detection, as the box says, so what is asked for meanwhile is refused, and a view waits, with
// detection's name (X06: the page named the read of the run instead, "The page's read of the last run is still running").
// Detection has ended in the engine: Cancel no longer stops anything, so the box no longer offers it, nor do the words.
test("page: while detection's refresh reads the run again, its box stays, actions are refused and views wait with detection's name", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const read = holdIn(A, "getRun");
  await click(page.button("Analyse"));
  await settleUntil(() => A.busy === "getRun");
  assert.deepEqual([A.busy, read.held, progressBox(page)], ["getRun", 1, DETECTION_FINISHING], "detection has ended in the engine; its refresh reads the run");
  assert.deepEqual(await newToasts(page, () => click(page.button("Re-score last run"))), [["fp-toast warn", DETECTION_FINISHES]]);
  assert.deepEqual(await newToasts(page, () => page.open("Network graph")), [], "the graph opened: no toast");
  assert.ok(page.root.textContent.includes(WAITING_FOR_DETECTION), "the graph waits for detection");
  await read.end();
  await settle(8);
  assert.deepEqual([A.busy, progressBox(page), graphCountsIn(page)], [null, null, true], "the box gone, the graph laid out");
  assert.ok(page.toasts().includes("3 anomalies in 19 sessions"), page.toasts().join(" | "));
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

// Vector DB's Import bundle reads "Importing…" while its import runs, and "Import bundle…" again once it has ended, also when
// the page refused it because another operation ran (X14: the label stayed "Importing…")
test("page: Import bundle reads Importing… while its import runs, and Import bundle… again once it has ended or been refused", LIMIT, async () => {
  const { A } = await twoTabs();
  const bundle = (await A.call("exportBundle")).data;
  const page = await appPage(A, "vdb", { ui: pageUi });
  const input = () => find(page.root, (el) => el.localName === "input" && el.getAttribute("type") === "file" && el.getAttribute("accept") === ".fpvdb");
  const label = () => input().parentNode.textContent.trim();
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  assert.equal(label(), "Import bundle…");
  // refused: detection runs, held in the engine
  const hold = holdDetect(A);
  await page.open("Data & baseline");
  await click(page.button("Analyse"));
  await page.open("Vector DB");
  assert.deepEqual(await newToasts(page, () => chooseFiles(input(), [new File([bundle], "baseline.fpvdb")])), [["fp-toast warn", DETECTION_RUNS]]);
  assert.deepEqual([label(), nCalls("importBundle")], ["Import bundle…", 0], "refused, not sent: the label is back");
  await hold.release();
  // run: held in the engine, then ended
  const imp = holdIn(A, "importBundle");
  await chooseFiles(input(), [new File([bundle], "baseline.fpvdb")]);
  assert.deepEqual([A.busy, label()], ["importBundle", "Importing…"]);
  await imp.end();
  await settle(8);
  assert.deepEqual([A.busy, label(), nCalls("importBundle")], [null, "Import bundle…", 1]);
  assert.ok(page.toasts().includes("Baseline imported"), page.toasts().join(" | "));
  page.close();
});

// An Embedding map that waited for a baseline build which left fewer than 3 baseline sessions asks for no projection and says
// there is nothing to map (X22: the guard had been tested only with a baseline cleared to none; one of 1 or 2 sessions asked
// all the same)
test("page: an Embedding map that waited for the build of a baseline of 2 sessions asks for nothing and says there is nothing to map", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "data", { ui: pageUi });
  const nCalls = (m) => page.calls.filter((c) => c.method === m).length;
  const two = sessionsFile(LIVE.slice(0, 2));
  await chooseFiles(find(page.card("Baseline"), (el) => el.localName === "input" && el.getAttribute("type") === "file"), [new File([two.data], two.name)]);
  await settle(8);
  const build = holdIn(A, "buildBaseline");
  await click(page.button("Build baseline"));
  assert.equal(A.busy, "buildBaseline");
  await page.open("Embedding map");
  assert.ok(page.root.textContent.includes("Waiting for the baseline build to finish…"), "the map (of the baseline before) waits");
  const maps = nCalls("embeddingMap");
  await build.end();
  await settle(8);
  assert.deepEqual([A.busy, A.baseline.size, nCalls("embeddingMap")], [null, 2, maps], "built with 2 sessions; no projection asked");
  assert.ok(page.root.textContent.includes("Nothing to map yet"), page.root.textContent.slice(0, 300));
  assert.deepEqual(page.toastsOf("error"), []);
  page.close();
});

// busy.js QUICK_CALLS are the engine's quick calls (src/worker/host.js call): those it answers while it runs another; the page
// counts every other call as a long one, which it sends one at a time
test("busy.js: QUICK_CALLS are the calls the engine answers while it runs another", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const methods = Object.getOwnPropertyNames(EngineHost.prototype).filter((k) => k.startsWith("rpc_")).map((k) => k.slice(4));
  A.busy = "detect";
  const answered = [];
  for (const m of methods) if ((await A.call(m, {}).then(() => "", (e) => e.message)) !== "busy with detect") answered.push(m);
  A.busy = null;
  assert.deepEqual(answered.sort(), [...QUICK_CALLS].sort());
  assert.ok(methods.length > QUICK_CALLS.size + 10);
  // the Threat IPs view's read-only calls work while a long operation runs, as the Destinations view's do
  for (const m of ["threatSummary", "threatSources", "threatSource", "threatAddresses", "threatAddress", "threatExport"]) assert.ok(QUICK_CALLS.has(m), m);
  // and the Patterns tab's (library, drill-down, catalogue)
  assert.ok(QUICK_CALLS.has("patterns"));
});

// The hook behind the waits (components.jsx useViewOp), alone: what the page tests cannot make happen in order
test("useViewOp: a view's operation waits while another runs, then the last request made runs; refused all the same it waits again, another failure is not retried, a closed view runs nothing", LIMIT, async () => {
  const { h, render, useViewOp, busyError } = hookUi;
  const { root } = newPage();
  let ended, idleNow = new Promise((r) => { ended = r; });
  const runs = [];
  // the requests run, in order, as text: a view that asks again for ever (the 040h mutation B10) has run millions, and an
  // assertion message that showed them all, with its diff, ran the test file out of memory (at about 1 GB a second)
  const ran = () => (runs.length > 12 ? `${runs.slice(0, 12).join(",")},… (${runs.length} runs)` : runs.join(","));
  let refuse = 0, fail = false;
  const start = async (args) => {
    runs.push(args.n);
    if (refuse > 0) { refuse--; throw busyError("tune"); }
    if (fail) throw new Error("layout failed");
  };
  let op;
  const View = ({ busy }) => { op = useViewOp(() => busy, () => idleNow, start); return h("p", null, op.waiting || "-"); };
  render(h(View, { busy: "detect" }), root);
  await settle();
  // two requests while detection runs: they wait, and the view says for what
  op.ask({ n: 1 });
  op.ask({ n: 2 });
  await settle();
  assert.deepEqual([ran(), root.textContent], ["", "detect"]);
  // detection ends, and another operation started first refuses the request (BusyError): it waits again, then runs
  refuse = 1;
  ended();
  await settle();
  assert.equal(ran(), "2,2", "the last request; refused, then run again");
  render(h(View, { busy: null }), root);
  await settle();
  assert.equal(root.textContent, "-");
  // another failure is the operation's to report (runOp toasts it): not run again
  fail = true;
  op.ask({ n: 3 });
  await settle();
  assert.equal(ran(), "2,2,3");
  fail = false;
  // a request waiting when the view closes never runs
  idleNow = new Promise((r) => { ended = r; });
  render(h(View, { busy: "detect" }), root);
  await settle();
  op.ask({ n: 4 });
  await settle();
  render(null, root);
  await settle(); // Preact runs an unmounted component's effect cleanups after the render
  ended();
  await settle();
  assert.equal(ran(), "2,2,3");
});

// ---- 0.4.1: the display fixes, rendered (tools/ui_layout_check.cjs measures them in Chromium; display.test.mjs the chart
// options as ECharts lays them out and the label placement) ----

const classes = (el) => (el?.getAttribute("class") || "").split(/\s+/).filter(Boolean);
const wait = (ms) => new Promise((res) => setTimeout(res, ms));

/**
 * A browser's layout in the test DOM, for fn: an element's box is what the test sets (el.fpRect: getBoundingClientRect;
 * el.fpBox: clientLeft, clientWidth, scrollWidth), 0 otherwise, and ResizeObserver records its observers and the elements
 * each observes (fn's second argument: the elements observed by the observers not disconnected); their callbacks are called
 * by the test (fn's first argument), as a browser calls them after a layout. Taken away again afterwards.
 */
async function withLayout(fn) {
  const proto = Object.getPrototypeOf(newPage().root);
  const observers = [];
  proto.getBoundingClientRect = function () { return this.fpRect ?? { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0 }; };
  for (const k of ["clientLeft", "clientWidth", "scrollWidth"]) Object.defineProperty(proto, k, { configurable: true, get() { return this.fpBox?.[k] ?? 0; } });
  globalThis.ResizeObserver = class { constructor(cb) { this.cb = cb; this.els = []; observers.push(this); } observe(el) { this.els.push(el); } disconnect() { this.gone = true; } };
  try {
    return await fn(async () => { for (const o of observers.filter((x) => !x.gone)) o.cb([]); await settle(4); },
      () => observers.filter((x) => !x.gone).flatMap((o) => o.els));
  }
  finally {
    delete proto.getBoundingClientRect;
    for (const k of ["clientLeft", "clientWidth", "scrollWidth"]) delete proto[k];
    delete globalThis.ResizeObserver;
  }
}

test("Anomalies table: Start (UTC) shows the date and the time each whole, the time under the date in a narrow column", LIMIT, async () => {
  const { A } = await twoTabs();
  const starts = (await A.call("getRun")).anomalies.map((a) => fmtTime(a.start)).sort();
  const page = await appPage(A, "anomalies", { ui: pageUi });
  const card = page.card("Anomalies");
  const heads = findAll(card, (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼]/g, "").trim());
  const i = heads.indexOf("Start (UTC)");
  assert.ok(i >= 0, heads.join(", "));
  const cells = findAll(card, (el) => el.localName === "tr" && classes(el).includes("clickable")).map((tr) => tr.childNodes[i]);
  assert.equal(cells.length, starts.length);
  for (const td of cells) {
    // not one unbreakable line (the column's 150 px): two unbreakable parts with a space between, which a narrow column wraps
    assert.ok(!classes(td).includes("nowrap"), td.getAttribute("class"));
    const parts = findAll(td, (el) => classes(el).includes("fp-nw")).map((el) => el.textContent);
    assert.equal(parts.length, 2);
    assert.match(parts[0], /^\d{4}-\d\d-\d\d$/);
    assert.match(parts[1], /^\d\d:\d\d:\d\dZ$/);
    assert.equal(td.textContent, `${parts[0]} ${parts[1]}`);
  }
  // the sessions' own start times, as before
  assert.deepEqual(cells.map((td) => td.textContent).sort(), starts);
  page.close();
});

test("a table wider than its box says so over it, names the columns out of view, follows its scrolling, and says nothing once it fits; the line is shown at every width in both themes; the box and the table are both watched for a new size", LIMIT, async () => {
  const { A } = await twoTabs();
  await withLayout(async (layoutDone, observed) => {
    const page = await appPage(A, "anomalies", { ui: pageUi });
    const card = page.card("Anomalies");
    const wrap = find(card, (el) => classes(el).includes("fp-table-wrap"));
    // the box, and the table in it: a table that grows or shrinks in a box that keeps its size (rows filtered) changes
    // which columns are out of view as well
    const table = find(wrap, (el) => el.localName === "table");
    assert.equal(table.parentNode, wrap);
    assert.ok(observed().includes(wrap) && observed().includes(table), "the box and the table are observed");
    const ths = findAll(wrap, (el) => el.localName === "th");
    const hint = () => find(card, (el) => classes(el).includes("fp-scroll-hint"));
    // nothing laid out yet (every box 0): no line
    assert.equal(hint(), null);
    // the 0.4.0 table at 1600 px with a session open: its columns' widths in a 774 px box
    const widths = [179, 96, 102, 72, 97, 88, 150, 63, 114, 84];
    assert.equal(ths.length, widths.length);
    const total = widths.reduce((a, b) => a + b, 0);
    const lay = (scroll, box) => {
      wrap.fpRect = { left: 100, right: 102 + box, top: 0, bottom: 300, width: box + 2, height: 300 };
      wrap.fpBox = { clientLeft: 1, clientWidth: box, scrollWidth: Math.max(total, box) };
      let x = 101 - scroll;
      ths.forEach((th, i) => { th.fpRect = { left: x, right: x + widths[i], top: 0, bottom: 30, width: widths[i], height: 30 }; x += widths[i]; });
    };
    lay(0, 774);
    await layoutDone();
    assert.equal(hint()?.textContent, "→ Scroll sideways for 4 more columns: Start (UTC), NN sim., Top signal, Disposition");
    assert.equal(hint().localName, "p");
    assert.equal(hint().nextSibling, wrap, "over the table");
    // shown: nothing from the line up to the page hidden, and the style sheet shows it (in both themes, at every width)
    page.root.setAttribute("class", "fp-root");
    const css = styleSheet();
    for (const media of css.mediaCases()) for (const theme of ["light", "dark"]) {
      page.root.setAttribute("data-theme", theme);
      for (let n = hint(); n && n !== page.root; n = n.parentNode) {
        assert.ok(!n.hasAttribute("hidden") && n.getAttribute("aria-hidden") !== "true", `${n.localName}.${n.getAttribute("class")}`);
        const st = css.style(n, media);
        assert.ok(st.display !== "none" && [undefined, "visible", "inherit"].includes(st.visibility) && st.opacity !== "0" && !/^0(px)?$/.test(st["font-size"] ?? "")
          && !/^0(px)?$/.test(st.height ?? "") && st.position !== "absolute", `${n.localName}.${n.getAttribute("class")}: ${JSON.stringify(st)} (${theme}, ${JSON.stringify(media)})`);
      }
    }
    // scrolled to the end (a scroll event, no resize)
    lay(total - 774, 774);
    wrap.dispatchEvent({ type: "scroll", bubbles: false });
    await settle(4);
    assert.equal(hint()?.textContent, "← Scroll sideways for 2 more columns: Assessment, Score");
    // a box as wide as the table: the line goes
    lay(0, total);
    await layoutDone();
    assert.equal(hint(), null);
    page.close();
  });
});

test("Settings: the cap-boundary OUTLIER threshold's field is wide enough for its whole hint, \"same as OUTLIER\" (150 px; the other number fields 110 px), at every width in both themes", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "settings");
  const f = page.field("fp-set-cap_outlier_threshold"), other = page.field("fp-set-min_flows");
  assert.ok(f && other);
  assert.equal(f.getAttribute("placeholder"), "same as OUTLIER");
  assert.equal(f.getAttribute("type"), "number");
  assert.ok(classes(f).includes("fp-hinted"));
  assert.ok(!classes(other).includes("fp-hinted"));
  const css = styleSheet();
  const px = (v) => parseFloat(String(v).split(/\s+/)[0]);
  const root = page.root;
  root.setAttribute("class", "fp-root"); // main.jsx mounts the page in .fp-root (the themes' colours are set on it)
  for (const media of css.mediaCases()) for (const theme of ["light", "dark"]) {
    root.setAttribute("data-theme", theme);
    const at = `${theme}, ${JSON.stringify(media)}`;
    const st = css.style(f, media);
    assert.equal(st.width, "150px", at);
    assert.equal(css.style(other, media).width, "110px", at);
    // the hint as Chromium draws it at the page's font takes 101 px (npm run check:layout measures it): 150 px less the
    // padding, the borders and the spin buttons (15 px) leaves room for it
    const inner = px(st.width) - px(st["padding-left"]) - px(st["padding-right"]) - 2 * px(st.border) - 15;
    assert.ok(inner >= 101, `${inner} px inside (${at})`);
  }
  page.close();
});

test("Overview: the Sessions over time chart's threshold line is named in a key under the chart, not in the chart; the Table view has no key", LIMIT, async () => {
  const { A } = await twoTabs();
  const run = await A.call("getRun");
  globalThis.fpCharts = [];
  const page = await appPage(A, "overview", { ui: overviewUi });
  const LABEL = "Scatter of session similarity over time";
  const chart = find(page.root, (el) => el.getAttribute("data-chart") === LABEL);
  const key = () => find(page.root, (el) => classes(el).includes("fp-chart-key"));
  assert.ok(chart && key());
  assert.equal(key().previousSibling, chart, "right under the chart");
  assert.ok(classes(key()).includes("fp-legend"));
  // shown: nothing from the key up to the page hidden, and the style sheet shows it (in both themes, at every width)
  for (let n = key(); n && n !== page.root; n = n.parentNode) assert.ok(!n.hasAttribute("hidden") && n.getAttribute("aria-hidden") !== "true", `${n.localName}.${n.getAttribute("class")}`);
  page.root.setAttribute("class", "fp-root");
  const css = styleSheet();
  for (const media of css.mediaCases()) for (const theme of ["light", "dark"]) {
    page.root.setAttribute("data-theme", theme);
    for (let n = key(); n && n !== page.root; n = n.parentNode) {
      const st = css.style(n, media);
      assert.ok(st.display !== "none" && [undefined, "visible", "inherit"].includes(st.visibility), `${n.localName}.${n.getAttribute("class")}: ${st.display} ${st.visibility} (${theme}, ${JSON.stringify(media)})`);
    }
  }
  assert.deepEqual(findAll(key(), (el) => classes(el).includes("k")).map((k) => k.textContent), [`OUTLIER threshold ${run.thresholds.outlier}`]);
  const sw = find(key(), (el) => classes(el).includes("sw"));
  assert.deepEqual(classes(sw), ["sw", "line"]);
  assert.equal(sw.getAttribute("aria-hidden"), "true");
  // the chart draws its lines from the same thresholds (charts.jsx gives them no label: display.test.mjs)
  const props = globalThis.fpCharts.findLast((p) => p.label === LABEL);
  assert.equal(props.option.thresholds.outlier, run.thresholds.outlier);
  await click(byText(page.root, "button", "Table"));
  assert.equal(key(), null);
  page.close();
});

test("Network graph: each always-shown label takes the side the placement gives for the graph as drawn (measured with its background), its text over the nodes and its background under them; placed again once the view keeps still after a zoom; Fit puts the camera back", LIMIT, async () => {
  const { A } = await twoTabs();
  const VARS = { "--surface-1": "#fafafb", "--text-primary": "#111111" };
  globalThis.getComputedStyle = () => ({ getPropertyValue: (n) => VARS[n] ?? "#808080" });
  try {
    globalThis.fpSigma = null;
    const page = await appPage(A, "graph", { ui: graphUi });
    for (let i = 0; i < 50 && !globalThis.fpSigma; i++) { await wait(20); await settle(2); }
    const s = globalThis.fpSigma;
    assert.ok(s, "the renderer was made");
    await wait(20);
    const st = s.options.styles.nodes;
    assert.deepEqual(st.labelPosition, { attribute: "labelPos", defaultValue: "right" });
    // sigma.js draws its layers in order; in a layer, backdrops, then the nodes, then label backgrounds and labels' text.
    // A label's text is in its node's layer, after every node drawn before it (none of a lower layer is drawn over it), and
    // its background is a backdrop around the label alone, drawn before that layer's nodes (it hides none of them); no
    // labelBackground, which sigma.js draws over the nodes of the label's layer
    const LAYERS = ["edges", "topEdges", "nodes", "topNodes"], layer = (d) => LAYERS.indexOf(d ?? "nodes");
    assert.equal(st.labelBackgroundColor, undefined);
    const states = [[{}, {}, {}], [{ forceLabel: true }, {}, {}], [{ forceLabel: true }, { isHovered: true }, {}], [{}, { isHighlighted: true }, { hasHighlighted: true }],
      [{ forceLabel: true }, {}, { hasHighlighted: true }]];
    for (const [a, state, gs] of states) {
      const at = JSON.stringify([a, state, gs]);
      assert.equal(st.labelDepth(a, state, gs), st.depth(a, state, gs), `the label in its node's layer: ${at}`);
      // over every node not pointed at or pinned
      assert.ok(layer(st.labelDepth(a, state, gs)) >= layer(st.depth({}, {}, {})), at);
    }
    assert.equal(st.labelDepth({}, {}, {}), "nodes");
    assert.equal(st.labelDepth({}, { isHovered: true }, {}), "topNodes");
    assert.equal(st.labelDepth({}, { isHighlighted: true }, {}), "topNodes");
    // the background: shown with every label shown always, around the label alone; with the node too when pointed at
    assert.equal(st.backdropColor, "#fafafb");
    assert.ok(st.backdropLabelPadding > 0);
    assert.equal(st.backdropVisibility({ forceLabel: true }, {}, {}), "visible");
    assert.equal(st.backdropArea({ forceLabel: true }, {}, {}), "label");
    assert.equal(st.backdropVisibility({ forceLabel: true }, {}, { hasHighlighted: true }), "hidden", "a label hidden while a node is pinned");
    assert.equal(st.backdropVisibility({}, { isHighlighted: true }, { hasHighlighted: true }), "visible");
    assert.equal(st.backdropArea({}, { isHighlighted: true }, { hasHighlighted: true }), "label");
    assert.equal(st.backdropVisibility({}, { isHovered: true }, {}), "visible");
    assert.equal(st.backdropArea({}, { isHovered: true }, {}), "both");
    assert.equal(st.backdropVisibility({}, {}, {}), "hidden", "no label shown always: no backdrop");
    const g = s.graph;
    const forced = g.filterNodes((k, a) => a.forceLabel);
    assert.ok(forced.length >= 4, `${forced.length} always-shown labels`);
    // the sides placeLabels gives for the graph as the renderer measures it now
    const want = ({ withZ = true } = {}) => {
      const pos = new Map(), nodes = [], labels = [];
      g.forEachNode((k, a) => {
        const d = s.getNodeDisplayData(k), p = s.framedGraphToViewport(d), r = s.scaleSize(d.size);
        pos.set(k, p);
        nodes.push({ key: k, x: p.x, y: p.y, r });
        // the label's box with its background's padding around the text (the backdrop's, which sigma.js's nodeLabelBox
        // measures as a labelBackground's); in the graph's order: placeLabels takes the more important first itself
        const bg = { labelBackgroundColor: st.backdropColor, labelBackgroundPadding: st.backdropLabelPadding };
        if (a.forceLabel) labels.push({ key: k, x: p.x, y: p.y, z: withZ ? a.z : 0, boxes: Object.fromEntries(LABEL_SIDES.map((side) => [side, s.labelRenderer.nodeLabelBox({ ...d, labelVisibility: "visible", labelPosition: side, ...bg }, r)])) });
      });
      const edges = g.mapEdges((e, a, u, v) => ({ x1: pos.get(u).x, y1: pos.get(u).y, x2: pos.get(v).x, y2: pos.get(v).y }));
      return placeLabels({ labels, nodes, edges, ...s.getDimensions() });
    };
    const shown = () => forced.map((k) => [k, g.getNodeAttribute(k, "labelPos")]);
    const calls = s.nodeLabelBoxCalls.length;
    const first = want();
    assert.deepEqual(shown(), forced.map((k) => [k, first.get(k)]));
    // the view measured each label with the background's padding
    const measured = s.nodeLabelBoxCalls.slice(0, calls);
    assert.ok(measured.length >= 4 * forced.length, `${measured.length} boxes measured`);
    for (const d of measured) assert.deepEqual([d.labelBackgroundColor, d.labelBackgroundPadding], ["#fafafb", st.backdropLabelPadding]);
    // zoomed out six times: the nodes close in; placed again 200 ms after the last frame
    s.camera.ratio = 6;
    const zoomed = want();
    // (the importance matters for this view: the labels in the order of the graph alone take other sides)
    assert.notDeepEqual([...want({ withZ: false })].sort(), [...zoomed].sort(), "the zoomed view tells the importance");
    assert.ok(forced.some((k) => zoomed.get(k) !== first.get(k)), "the zoom changes some sides");
    s.emit("afterRender");
    await wait(50);
    assert.deepEqual(shown(), forced.map((k) => [k, first.get(k)]), "not while the view may still move");
    await wait(300);
    assert.deepEqual(shown(), forced.map((k) => [k, zoomed.get(k)]));
    // Fit: the camera back to where it started (sigma.js's Camera.reset, animated)
    const cam = s.getCamera();
    cam.calls.length = 0;
    await click(byText(page.root, "button", "Fit"));
    assert.deepEqual(cam.calls.filter(([m]) => m !== "getState"), [["reset", { duration: 300 }]]);
    assert.equal(s.camera.ratio, 1);
    page.close();
    await settle(2);
    assert.equal(s.killed, true, "the renderer is ended with the view");
  } finally { delete globalThis.getComputedStyle; }
});

test("Network graph filter: session kinds, peer kinds, listed only, minimum flows and a service hide on the renderer (its isHidden states) what fails them, as graphfilter.js gives; the counts say what is shown of what; a pinned node the filter hides is let go; Find names a match the filter hides; Reset filter shows everything again; Save image is offered", LIMIT, async () => {
  const { A } = await twoTabs();
  const VARS = { "--surface-1": "#fafafb", "--text-primary": "#111111" };
  globalThis.getComputedStyle = () => ({ getPropertyValue: (n) => VARS[n] ?? "#808080", fontFamily: "sans-serif" });
  try {
    globalThis.fpSigma = null;
    const page = await appPage(A, "graph", { ui: graphUi });
    for (let i = 0; i < 50 && !globalThis.fpSigma; i++) { await wait(20); await settle(2); }
    const s = globalThis.fpSigma;
    assert.ok(s, "the renderer was made");
    await wait(20); await settle(2);
    const g = s.graph;
    // the worker's graph as the view was given it: the nodes, and the edges at their places in it (idx)
    const data = { nodes: g.mapNodes((k, a) => a.data), edges: [] };
    g.forEachEdge((e, a) => { data.edges[a.idx] = a.data; });
    const hiddenNodes = () => g.filterNodes((k) => s.getNodeState(k).isHidden).sort();
    const hiddenEdges = () => g.filterEdges((e) => s.getEdgeState(e).isHidden).map((e) => g.getEdgeAttribute(e, "idx")).sort((a, b) => a - b);
    const want = (f) => {
      const r = applyGraphFilter(data, { ...GRAPH_FILTER_DEFAULT, ...f });
      return { nodes: g.filterNodes((k) => !r.nodes.has(k)).sort(), edges: g.mapEdges((e, a) => a.idx).filter((i) => !r.edges.has(i)).sort((a, b) => a - b), r };
    };
    const status = () => find(page.root, (el) => el.localName === "span" && el.textContent.startsWith("Filter shows"))?.textContent ?? null;
    assert.deepEqual(hiddenNodes(), []);
    assert.equal(status(), null, "no filter: the plain counts");
    const group = find(page.root, (el) => el.getAttribute?.("aria-label") === "Filter the graph" && el.getAttribute("role") === "group");
    assert.ok(group, "the filter row");
    for (const label of ["Normal", "OUTLIER", "CLUSTER", "Internal", "External", "Listed only", "min flows", "service"]) assert.ok(fieldIn(group, label), label);
    assert.equal(byText(group, "button", "Reset filter"), null, "Reset filter only once something is filtered");
    const kinds = new Set(data.nodes.filter((n) => n.kind === "session").map((n) => (n.types.includes("CLUSTER") ? "CLUSTER" : n.types.includes("OUTLIER") ? "OUTLIER" : "normal")));
    assert.ok(kinds.has("normal") && (kinds.has("OUTLIER") || kinds.has("CLUSTER")), [...kinds].join());

    // pin a normal session, then hide normal sessions: hidden as graphfilter.js says, and the pin let go
    const normal = g.findNode((k, a) => a.data.kind === "session" && !a.data.types.length);
    s.emit("clickNode", { node: normal });
    await settle(2);
    assert.ok(find(page.root, (el) => el.getAttribute?.("aria-label") === "Node details"), "pinned");
    await toggle(fieldIn(group, "Normal"));
    await settle(2);
    let w = want({ normal: false });
    assert.ok(w.nodes.length > 0 && w.nodes.includes(normal));
    assert.deepEqual(hiddenNodes(), w.nodes);
    assert.deepEqual(hiddenEdges(), w.edges);
    assert.equal(find(page.root, (el) => el.getAttribute?.("aria-label") === "Node details"), null, "a hidden pinned node is let go");
    assert.equal(status(), `Filter shows ${w.r.counts.host[0]} of ${w.r.counts.host[1]} source IPs · ${w.r.counts.session[0]} of ${w.r.counts.session[1]} sessions · ${w.r.counts.peer[0]} of ${w.r.counts.peer[1]} peers`);
    assert.ok(byText(group, "button", "Reset filter"));

    // Find: a match the filter hides is named, not selected
    const findBox = find(page.root, (el) => el.getAttribute?.("aria-label") === "Find node");
    await type(findBox, g.getNodeAttribute(normal, "label"), { settleEach: false });
    // (the test DOM has no form submission: the form's submit event, as Enter or the Find button gives it)
    const form = findBox.parentNode;
    assert.equal(form.localName, "form");
    form.dispatchEvent({ type: "submit", target: form, bubbles: true, defaultPrevented: false, cancelBubble: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {} });
    await settle(2);
    assert.ok(page.root.textContent.includes(`${g.getNodeAttribute(normal, "label")} is hidden by the filter (Reset filter shows it)`), "named as hidden");

    // and a minimum of flows and external peers only, on top: the same rules
    await type(fieldIn(group, "min flows"), "3");
    await toggle(fieldIn(group, "Internal"));
    await settle(2);
    w = want({ normal: false, minFlows: "3", internal: false });
    assert.deepEqual(hiddenNodes(), w.nodes);
    assert.deepEqual(hiddenEdges(), w.edges);
    // a service: as typed, each keystroke
    const svc = data.edges.find((e) => e?.kind === "flow" && e.services?.length)?.services[0];
    await click(byText(group, "button", "Reset filter"));
    await settle(2);
    assert.deepEqual(hiddenNodes(), [], "Reset filter: everything shown");
    assert.equal(fieldIn(group, "Normal").checked, true);
    assert.equal(fieldIn(group, "min flows").value, "1");
    await type(fieldIn(group, "service"), svc);
    await settle(2);
    w = want({ service: svc });
    assert.ok(w.nodes.length > 0, `a service hides something (${svc})`);
    assert.deepEqual(hiddenNodes(), w.nodes);
    // listed only: no address is listed in this run, so everything goes
    await click(byText(group, "button", "Reset filter"));
    await toggle(fieldIn(group, "Listed only"));
    await settle(2);
    w = want({ listedOnly: true });
    assert.deepEqual(hiddenNodes(), w.nodes);
    assert.equal(w.r.nodes.size, data.nodes.filter((n) => n.listed).length ? w.r.nodes.size : 0);

    // Save image: the width to pick (4K first) and the button
    const width = find(page.root, (el) => el.localName === "select" && el.getAttribute("aria-label") === "Image width");
    assert.ok(width);
    assert.deepEqual(findAll(width, (el) => el.localName === "option").map((o) => o.textContent), ["1920 px", "3840 px (4K)", "7680 px (8K)"]);
    assert.equal(width.value, "3840");
    const save = byText(page.root, "button", "Save image (PNG)");
    assert.ok(save && !save.disabled);
    page.close();
    await settle(2);
  } finally { delete globalThis.getComputedStyle; }
});

test("DataTable steadyWidth: the table keeps the widest natural width its rows have given it for the key (rows filtered out, a remount); another key starts from its own rows; without a key no width is set", LIMIT, async () => {
  const { h, render, DataTable } = hookUi;
  await withLayout(async (layoutDone) => {
    const { root } = newPage();
    const columns = [{ key: "a", label: "A" }];
    const rowsOf = (n) => Array.from({ length: n }, (_, i) => ({ session_id: `s${i}`, a: "x".repeat(i + 1) }));
    // the table's natural width (style width min-content, min-width 0): 100 px and 10 a character of its longest cell; as
    // laid out otherwise: the box's 900 px
    const table = () => find(root, (el) => el.localName === "table");
    const lay = () => {
      table().getBoundingClientRect = function () {
        const natural = this.style.width === "min-content" && this.style.minWidth === "0px";
        const cells = findAll(this, (el) => el.localName === "td" && !classes(el).includes("fp-muted")); // not the "No rows" line
        const w = natural ? 100 + 10 * Math.max(0, ...cells.map((td) => td.textContent.length)) : 900;
        return { left: 0, right: w, top: 0, bottom: 20, width: w, height: 20 };
      };
    };
    const show = async (rows, steadyWidth) => { render(h(DataTable, { columns, rows, steadyWidth }), root); await settle(4); };
    const minWidth = () => table().style.minWidth || "";
    await show(rowsOf(6), "run-1");
    lay();
    await layoutDone();
    assert.equal(minWidth(), "160px", "6 rows: the longest cell 6 characters");
    assert.equal(table().style.width, undefined, "the style the measure set is put back");
    // filtered to 1 row, then none: the width stays
    await show(rowsOf(1), "run-1");
    assert.equal(minWidth(), "160px");
    await show([], "run-1");
    assert.equal(minWidth(), "160px");
    // more rows, a longer cell (All sessions): wider, and it stays
    await show(rowsOf(9), "run-1");
    assert.equal(minWidth(), "190px");
    await show(rowsOf(2), "run-1");
    assert.equal(minWidth(), "190px");
    // closed and opened again on 1 row: the width kept for the key, at once (in the first frame, before any measure)
    render(null, root);
    await settle(2);
    render(h(DataTable, { columns, rows: rowsOf(1), steadyWidth: "run-1" }), root);
    assert.equal(minWidth(), "190px", "in the first frame");
    await settle(4);
    assert.equal(minWidth(), "190px");
    // another key (a new run): from its own rows
    lay();
    await show(rowsOf(2), "run-2");
    assert.equal(minWidth(), "120px");
    // no key: no width set, as before
    render(null, root);
    await settle(2);
    await show(rowsOf(6), null);
    lay();
    await layoutDone();
    assert.equal(minWidth(), "");
    render(null, root);
    await settle(2);
  });
});

test("Anomalies: the table keeps its width while the filter hides rows, so the session panel does not move; the Disposition cell's \"accepted\" tag goes under its label rather than widen the column", LIMIT, async () => {
  const { A } = await twoTabs();
  const run = await A.call("getRun");
  await withLayout(async (layoutDone) => {
    const page = await appPage(A, "anomalies", { ui: pageUi });
    const card = page.card("Anomalies");
    const table = find(card, (el) => el.localName === "table");
    const nRows = () => findAll(table, (el) => el.localName === "tr" && classes(el).includes("clickable")).length;
    // natural width: 500 px and 50 a row shown
    table.getBoundingClientRect = function () {
      const w = this.style.width === "min-content" && this.style.minWidth === "0px" ? 500 + 50 * nRows() : 1200;
      return { left: 0, right: w, top: 0, bottom: 20, width: w, height: 20 };
    };
    await layoutDone();
    const rows = nRows();
    assert.ok(rows >= 2, `${rows} rows`);
    assert.equal(table.style.minWidth, `${500 + 50 * rows}px`);
    const filter = find(card, (el) => el.localName === "input" && el.getAttribute("aria-label") === "Filter");
    await type(filter, run.anomalies[0].session_id);
    assert.ok(nRows() < rows && nRows() >= 1, `${nRows()} rows`);
    assert.equal(table.style.minWidth, `${500 + 50 * rows}px`, "one session's row");
    await type(filter, "zzz-no-such-row");
    assert.equal(nRows(), 0);
    assert.equal(table.style.minWidth, `${500 + 50 * rows}px`, "no row");
    await type(filter, "");
    assert.equal(nRows(), rows);
    page.close();
  });
  // the Disposition column: not kept to one line; a label set and the session accepted: the label and the tag each whole,
  // in a box that puts the tag under the label where the column is narrower than both
  const page = await appPage(A, "anomalies", { ui: pageUi });
  const card = page.card("Anomalies");
  const heads = findAll(card, (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼]/g, "").trim());
  const col = heads.indexOf("Disposition");
  assert.ok(col >= 0, heads.join(", "));
  await click(find(card, (el) => el.localName === "tr" && classes(el).includes("clickable")));
  await settle(6);
  await click(page.button("True positive"));
  await settle(6);
  await click(page.button("Accept as normal"));
  await settle(8);
  const td = findAll(card, (el) => el.localName === "tr" && classes(el).includes("clickable")).map((tr) => tr.childNodes[col]).find((x) => x.textContent.includes("accepted"));
  assert.ok(td, "a row reads accepted");
  assert.ok(!classes(td).includes("nowrap"), td.getAttribute("class"));
  const box = td.firstChild;
  assert.deepEqual(classes(box), ["fp-disp"]);
  assert.deepEqual([...box.childNodes].map((n) => [classes(n).join(" "), n.textContent]), [["fp-nw", "TP"], ["fp-tag", "accepted"]]);
  const css = styleSheet();
  page.root.setAttribute("class", "fp-root");
  for (const media of css.mediaCases()) {
    const b = css.style(box, media), label = css.style(box.firstChild, media), tag = css.style(box.lastChild, media);
    assert.deepEqual([b.display, b["flex-wrap"]], ["inline-flex", "wrap"], JSON.stringify(media));
    assert.deepEqual([label["white-space"], tag["white-space"]], ["nowrap", "nowrap"], JSON.stringify(media));
    assert.equal(tag["margin-left"], "0", "no indent when under the label");
  }
  page.close();
});

test("session panel Connections: Sent and Rcvd come right after Flows (in view in a narrow panel), and the last column is named Intervals, with its meaning", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "anomalies", { ui: pageUi });
  await click(find(page.card("Anomalies"), (el) => el.localName === "tr" && classes(el).includes("clickable")));
  await settle(8);
  const h3 = find(page.root, (el) => el.localName === "h3" && el.textContent.startsWith("Connections (top "));
  assert.ok(h3, "the session panel's Connections");
  let wrap = h3.nextSibling;
  while (wrap && !find(wrap, (el) => el.localName === "table")) wrap = wrap.nextSibling;
  const ths = findAll(find(wrap, (el) => el.localName === "table"), (el) => el.localName === "th");
  const label = (th) => th.textContent.replace(/[▲▼?]/g, "").trim();
  assert.deepEqual(ths.map(label), ["Peer", "Service", "Scope", "Flows", "Sent", "Rcvd", "Allowed", "Blocked", "+s first", "+s last", "Every (s)", "CV", "Intervals"]);
  const last = ths.at(-1);
  const help = find(last, (el) => el.getAttribute("title")) ?? last;
  assert.match(help.getAttribute("title") || "", /^Gaps between this connection's flows/);
  page.close();
});

test("style: from 1101 px the Anomalies table's column is as wide as the table needs and the panel keeps 420 px; the scroll line and the threshold key use the theme's secondary text colour", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "anomalies", { ui: pageUi });
  const split = find(page.root, (el) => classes(el).includes("fp-split-table"));
  assert.deepEqual(classes(split), ["fp-grid", "split", "fp-split-table"]);
  const css = styleSheet();
  const cols = (el, width) => css.style(el, { width })["grid-template-columns"];
  for (const width of [1101, 1280, 1400, 1401, 1600, 1920]) assert.equal(cols(split, width), "minmax(0, min-content) minmax(420px, 1fr)", `${width} px`);
  for (const width of [800, 1100]) assert.equal(cols(split, width), "1fr", `${width} px`);
  // the other two-column views are as they were
  const other = page.document.createElement("div");
  other.setAttribute("class", "fp-grid split");
  page.root.appendChild(other);
  for (const width of [1280, 1600]) assert.equal(cols(other, width), "minmax(420px, 1.1fr) minmax(420px, 1fr)");
  // the scroll line and the key's swatches, made in the page's root: the colour of the page's other secondary text (the
  // legends), which differs between the themes
  const root = page.root;
  root.setAttribute("class", "fp-root"); // main.jsx mounts the page in .fp-root (the themes' colours are set on it)
  const make = (tag, cls, parent = root) => { const el = page.document.createElement(tag); el.setAttribute("class", cls); parent.appendChild(el); return el; };
  const hint = make("p", "fp-scroll-hint");
  const key = make("div", "fp-legend fp-chart-key");
  const solid = make("span", "sw line", make("span", "k", key)), dashed = make("span", "sw line dashed", make("span", "k", key));
  const colours = {};
  for (const theme of ["light", "dark"]) {
    root.setAttribute("data-theme", theme);
    const secondary = normColor(css.style(key).color);
    colours[theme] = secondary;
    assert.equal(normColor(css.style(hint).color), secondary, theme);
    assert.equal(normColor(css.style(solid)["background-color"]), secondary, theme);
    const d = css.style(dashed);
    assert.ok(/^2px dashed /.test(d["border-top"]) && normColor(d["border-top"].replace(/^2px dashed /, "")) === secondary, `${d["border-top"]} (${theme})`);
    assert.equal(d.height, "0", theme);
    assert.ok([undefined, "none"].includes(d["background-image"]) && ["none", "transparent", undefined].includes(d["background-color"]), theme);
  }
  assert.notEqual(colours.light, colours.dark);
  page.close();
});

// ---- 0.5.0 shared components and the Patterns tab (spec 2.1, 2.3, 2.5, 2.6; WP3a) ----

// The Patterns tab's run: 60 source IPs at 09:00 on their own peers, and 57 of them (10.30.0.4-60) also with a first
// permitted RDP connection to one of their peers (new management-service access, not flagged: OUTLIER threshold 0.5, no
// CLUSTER), 10.30.0.5 and 10.30.0.6 approved sources; 10.30.0.1-3 each sweeping 20 new SSH peers at 14:00 (OUTLIER, likely:
// horizontal scanning and new management-service access)
const PAT_LIVE = [...Array.from({ length: 60 }, (_, s) => aggAt(`10.30.0.${s + 1}`, DAY4 + 9 * 3600 + s,
  [[`10.40.${s}.1`, "445/tcp"], [`10.40.${s}.2`, "389/tcp"], ...(s >= 3 ? [[`10.40.${s}.1`, "3389/tcp"]] : [])])),
  ...[1, 2, 3].map((s) => aggAt(`10.30.0.${s}`, DAY4 + 14 * 3600, Array.from({ length: 20 }, (_, i) => [`198.51.${100 + s}.${i + 1}`, "22/tcp"])))];
const PAT_APPROVED = [{ cidr: "10.30.0.5/32", purpose: "backup", owner: "ops", expires: "" }, { cidr: "10.30.0.6/32", purpose: "backup", owner: "ops", expires: "" }];
/** The engine with that run made (outlier: its OUTLIER threshold; -1 flags no session). */
async function patternTabs({ outlier = 0.5 } = {}) {
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "patterns" });
  await A.call("loadFiles", { purpose: "baseline", files: [sessionsFile(capAggs({ servers: 60, days: 3 }))] });
  await A.call("buildBaseline", { mode: "replace" });
  // no intel source on (the built-in list off): no listed_contact row
  await A.call("setConfig", { cfg: { outlier_threshold: outlier, cluster_min_hosts: 1000, approved_sources: PAT_APPROVED, intel_builtin: false } });
  await A.call("loadFiles", { purpose: "live", files: [sessionsFile(PAT_LIVE)] });
  await A.call("detect", {});
  return A;
}
const NINE = Object.keys(PATTERNS).filter((k) => k !== "listed_contact");
const tableIn = (node, label) => find(node, (el) => el.localName === "table" && (el.getAttribute("aria-label") || "").startsWith(label));
const bodyRows = (table) => findAll(table, (el) => el.localName === "tr" && el.parentNode?.localName === "tbody");
const cellsOf = (tr) => tr.childNodes.filter((el) => el.localName === "td");
const libRows = (page) => bodyRows(tableIn(page.root, "Pattern library"));
const libRow = (page, key) => libRows(page).find((tr) => cellsOf(tr)[0].textContent.startsWith(patternMeta(key).name));
const hasClass = (el, c) => (el.getAttribute?.("class") || "").split(/\s+/).includes(c);
const levelBadges = (node) => findAll(node, (el) => hasClass(el, "fp-verdict"));
const hideBox = (page) => find(page.root, (el) => el.localName === "input" && el.getAttribute("type") === "checkbox" && el.parentNode?.textContent.includes("Hide approved sources"));
// DOM nodes compared as booleans, with a message: a failing assert.equal or deepEqual on nodes formats their whole graph
// (parents, children, the document), which keeps the event loop from running until the watchdog ends the file
const nodeName = (el) => (el ? `${el.localName}${el.getAttribute?.("data-row-key") ? `[data-row-key=${el.getAttribute("data-row-key")}]` : ""}${el.getAttribute?.("aria-label") ? `[aria-label=${el.getAttribute("aria-label")}]` : ""}` : String(el));
const sameNode = (a, b, msg) => assert.ok(a === b, `${msg}: ${nodeName(a)}, expected ${nodeName(b)}`);
const noNode = (a, msg) => assert.ok(a === null || a === undefined, `${msg}: ${nodeName(a)}`);

test("Patterns: every pattern is a row, also at 0; the routine tag; Hide approved sources changes the not-flagged counts; the footer", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  const page = await appPage(A, "patterns", { ui: patternsUi });
  assert.equal(page.selected(), "Patterns");
  // the nine patterns in PATTERNS' order, whatever their counts (no intel source on: no listed_contact row)
  assert.deepEqual(libRows(page).map((tr) => NINE.find((k) => cellsOf(tr)[0].textContent.startsWith(patternMeta(k).name))), NINE);
  // a row at 0: its counts are 0 and its top sources "none", not "–"
  const v = cellsOf(libRow(page, "vertical_scanning"));
  assert.deepEqual([v[3].textContent, v[4].textContent, v[6].textContent], ["0", "0", "none"]);
  assert.equal(v[1].textContent, "at most suspected");
  assert.equal(v[2].textContent, "T1046 (possible)");
  assert.equal(find(v[2], (el) => el.getAttribute("title") === PATTERNS.vertical_scanning[4])?.textContent, "T1046 (possible)");
  // the routine tag (with its help) on the management-service row only; its key on hover; no ATT&CK technique
  const m = cellsOf(libRow(page, "management_service_access"));
  const routine = findAll(tableIn(page.root, "Pattern library"), (el) => hasClass(el, "fp-tag") && el.textContent === "routine");
  assert.equal(routine.length, 1);
  assert.ok(m[0].contains(routine[0]));
  assert.equal(routine[0].getAttribute("title"), ROUTINE_HELP);
  assert.ok(find(m[0], (el) => el.getAttribute("title") === "management_service_access"));
  assert.equal(m[1].textContent, "at most possible");
  assert.equal(m[2].textContent, "no technique");
  // flagged: the count by level in words; not flagged: muted, its meaning on hover, the approved sessions left out and named
  assert.equal(m[3].textContent, "3 likely");
  const nf = () => find(cellsOf(libRow(page, "management_service_access"))[4], (el) => hasClass(el, "fp-notflagged"));
  assert.equal(nf().textContent, "55 (2 approved hidden)");
  assert.equal(nf().getAttribute("title"), NOT_FLAGGED_TITLE);
  assert.equal(m[5].textContent, "583 flagged");
  // with the Threat IPs tab (WP3b) each top source IP is a button that opens it there (followed in the Threat IPs tests)
  assert.deepEqual(findAll(m[6], (el) => el.localName === "button" && hasClass(el, "fp-mono")).map((el) => el.textContent), ["10.30.0.1", "10.30.0.2", "10.30.0.3"]);
  assert.equal(m[7].textContent, "NOV-002");
  assert.equal(m[8].textContent, "–");
  const footer = () => page.card("Patterns").textContent;
  assert.ok(footer().includes("A session with more than one pattern counts once in each row."));
  assert.ok(footer().includes("58 sessions carry a pattern: 3 anomalies, 55 not flagged (only OUTLIER and CLUSTER flag a session)."), footer());
  assert.ok(footer().includes("2 not-flagged sessions from approved sources are hidden (Hide approved sources)."));
  assert.ok(footer().includes("0 anomalies carry no pattern: flagged for being unusual or clustered, with no attack-type signal."));
  assert.ok(footer().includes("Pattern names describe connection patterns; they do not identify who operated the activity, and AI involvement is unknown."));
  // Hide approved sources off: the approved sessions are counted
  assert.equal(hideBox(page).checked, true);
  await toggle(hideBox(page));
  await settle(6);
  assert.equal(page.sent("patterns").hideApproved, false);
  assert.equal(nf().textContent, "57");
  assert.equal(cellsOf(libRow(page, "management_service_access"))[5].textContent, "603 flagged");
  assert.ok(footer().includes("60 sessions carry a pattern: 3 anomalies, 57 not flagged (only OUTLIER and CLUSTER flag a session)."), footer());
  assert.ok(!footer().includes("are hidden"));
  // the Show options
  await click(byText(page.root, "button", "With flagged sessions"));
  assert.equal(libRows(page).length, 2);
  await click(byText(page.root, "button", "Not flagged only"));
  assert.equal(libRows(page).length, 1);
  await click(byText(page.root, "button", "All"));
  assert.equal(libRows(page).length, 9);
  // the chart, with its aria label, a "not flagged" series and its Table view
  const chart = globalThis.fpCharts.findLast((c) => c.label?.startsWith("Source IPs per pattern"));
  assert.ok(chart.option.series.some((x) => x.name === "not flagged" && x.itemStyle.decal));
  await click(byText(page.root, "button", "Table view"));
  assert.ok(tableIn(page.root, "Source IPs per pattern"));
  page.close();
});

test("Patterns drill-down: flagged sessions first, then the not-flagged ones, in pages of 50 (at most 50 documents read); a not-flagged session never shows a level; its row opens it, with its Patterns (not flagged) block", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  const reads = [];
  const getDocs = A.db.getDocs.bind(A.db);
  A.db.getDocs = async (name, ids) => { reads.push([name, ids.length]); return getDocs(name, ids); };
  const page = await appPage(A, "patterns", { ui: patternsUi });
  await click(libRow(page, "management_service_access"));
  await settle(8);
  const card = () => page.card("Pattern: new management-service access");
  const text = card().textContent;
  for (const t of ["at most possible", "no technique", PATTERNS.management_service_access[3], "Not visible in firewall logs:",
    "GAP-001 Logon success or failure; GAP-008 Application identity beyond the port", ROUTINE_HELP]) assert.ok(text.includes(t), t);
  const rows = () => bodyRows(tableIn(card(), "Sessions with"));
  const status = () => find(card(), (el) => el.getAttribute("role") === "status")?.textContent;
  assert.equal(rows().length, 50);
  assert.equal(status(), "Sessions 1-50 of 58 · 2 not-flagged sessions from approved sources hidden");
  // the three anomalies first, with their type and level; then the not-flagged sessions by start, the approved ones left out
  const first = rows().slice(0, 3).map(cellsOf);
  assert.deepEqual(first.map((c) => c[0].textContent), ["10.30.0.1", "10.30.0.2", "10.30.0.3"]);
  for (const c of first) {
    assert.ok(c[2].textContent.includes("OUTLIER"));
    assert.equal(levelBadges(c[3]).length, 1);
    assert.equal(c[3].textContent, "Likely (firewall-only)");
    assert.equal(c[4].textContent, "New admin service permitted for this source IP: 22/tcp (SSH port)");
  }
  const later = rows().slice(3);
  assert.deepEqual(later.slice(0, 3).map((tr) => cellsOf(tr)[0].textContent), ["10.30.0.4", "10.30.0.7", "10.30.0.8"]);
  for (const tr of later) {
    const c = cellsOf(tr);
    assert.equal(c[2].textContent, "not flagged");
    assert.equal(c[3].textContent, "not flagged");
    assert.equal(levelBadges(tr).length, 0, "no level on a not-flagged session");
    assert.ok(!find(tr, (el) => hasClass(el, "fp-badge")), "no OUTLIER or CLUSTER badge");
    assert.equal(find(c[3], (el) => hasClass(el, "fp-notflagged"))?.getAttribute("title"), NOT_FLAGGED_TITLE);
    assert.equal(c[4].textContent, "New admin service permitted for this source IP: 3389/tcp (RDP port)");
  }
  // the page read the evidence of its 47 not-flagged sessions only
  assert.deepEqual(reads, [["live", 47]]);
  // the next page: the 8 last
  assert.ok(byText(card(), "button", "Previous 50").disabled);
  await click(byText(card(), "button", "Next 50"));
  await settle(6);
  assert.equal(rows().length, 8);
  assert.equal(status(), "Sessions 51-58 of 58 · 2 not-flagged sessions from approved sources hidden");
  assert.deepEqual(page.sent("patterns"), { view: "sessions", key: "management_service_access", offset: 50, limit: 50, hideApproved: true });
  assert.ok(byText(card(), "button", "Next 50").disabled);
  assert.ok(reads.every(([, n]) => n <= 50));
  assert.deepEqual(reads.at(-1), ["live", 8]);
  await click(byText(card(), "button", "Previous 50"));
  await settle(6);
  assert.equal(rows().length, 50);
  // Hide approved sources off: 60 sessions, the Approved column names the approved ones
  await toggle(hideBox(page));
  await settle(8);
  assert.equal(status(), "Sessions 1-50 of 60");
  const heads = findAll(tableIn(card(), "Sessions with"), (el) => el.localName === "th").map((el) => el.textContent);
  assert.deepEqual(heads, ["Source IP", "Start (UTC)", "Flagged", "Level", "Evidence", "Approved"]);
  const approved = rows().filter((tr) => cellsOf(tr)[5].textContent === "approved source").map((tr) => cellsOf(tr)[0].textContent);
  assert.deepEqual(approved, ["10.30.0.5", "10.30.0.6"]);
  // a not-flagged session's row opens it: Anomalies, its panel with the patterns it matched, never a level or a score
  await click(rows().find((tr) => cellsOf(tr)[0].textContent === "10.30.0.5"));
  await settle(8);
  assert.equal(page.selected().replace(/\d+$/, ""), "Anomalies");
  const panel = find(page.root, (el) => el.localName === "section" && el.hasAttribute("data-split-panel"));
  assert.ok(find(panel, (el) => el.localName === "h2")?.textContent.startsWith("10.30.0.5@"));
  const block = find(panel, (el) => el.getAttribute("aria-label") === "Patterns (not flagged)");
  assert.ok(block, "Patterns (not flagged) block");
  // a group named by its aria-label (an aria-label on a div with no role is ignored by screen readers)
  assert.equal(block.getAttribute("role"), "group");
  for (const t of ["Patterns (not flagged)", "new management-service access", "(at most possible)", "ATT&CK: no technique",
    "New admin service permitted for this source IP: 3389/tcp (RDP port)", `Validate: ${PATTERNS.management_service_access[3]}`, "approved source", NOT_FLAGGED_SESSION]) {
    assert.ok(block.textContent.includes(t), t);
  }
  assert.equal(levelBadges(panel).length, 0);
  assert.ok(!panel.textContent.includes("Attack assessment"));
  page.close();
});

test("Patterns drill-down buttons: Show in Anomalies (every session, a pattern chip removed with the keyboard, the not-flagged ones say so), Show in network graph (its first 50 source IPs); the filter text matches pattern keys", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  const page = await appPage(A, "patterns", { ui: patternsUi });
  await click(libRow(page, "management_service_access"));
  await settle(8);
  // the Threat IPs tab (WP3b): its button is there (followed in the Threat IPs tests)
  assert.ok(byText(page.root, "button", "Show in Threat IPs"));
  await click(byText(page.root, "button", "Show in Anomalies"));
  await settle(8);
  assert.equal(page.selected().replace(/\d+$/, ""), "Anomalies");
  assert.equal(byText(page.root, "button", "All sessions").getAttribute("aria-pressed"), "true");
  const chip = () => find(page.root, (el) => hasClass(el, "fp-chip"));
  assert.ok(chip().textContent.startsWith("pattern new management-service access"));
  const heading = () => find(page.root, (el) => el.localName === "h2" && /^(Sessions|Anomalies) \(/.test(el.textContent))?.textContent;
  assert.equal(heading(), "Sessions (60)");
  const table = () => find(page.root, (el) => el.localName === "table" && el.parentNode && hasClass(el.parentNode, "fp-table-wrap"));
  const assessments = () => bodyRows(table()).map((tr) => cellsOf(tr)[0]);
  assert.equal(assessments().filter((td) => td.textContent === "not flagged").length, 57);
  assert.equal(assessments().filter((td) => levelBadges(td).length).length, 3);
  for (const td of assessments().filter((x) => x.textContent === "not flagged")) assert.equal(find(td, (el) => hasClass(el, "fp-notflagged")).getAttribute("title"), NOT_FLAGGED_TITLE);
  // the chip goes with the keyboard: every session again
  const remove = find(chip(), (el) => el.localName === "button");
  assert.equal(accessibleName(remove), "Remove the filter pattern new management-service access");
  assert.ok(tabOrder(page.root).includes(remove));
  await press(remove, "Enter");
  noNode(chip(), "the chip is gone");
  assert.equal(heading(), "Sessions (63)");
  // the filter text matches pattern keys
  await type(find(page.root, (el) => el.getAttribute("aria-label") === "Filter"), "horizontal_scanning");
  assert.equal(heading(), "Sessions (3)");
  // Show in network graph: the pattern's source IPs, the first 50 (flagged first), with how many more
  await page.open("Patterns");
  await click(libRow(page, "management_service_access"));
  await settle(8);
  await click(byText(page.root, "button", "Show in network graph"));
  await settle(10);
  assert.equal(page.selected(), "Network graph");
  const sent = page.sent("graph");
  assert.equal(sent.scope, "entities");
  assert.equal(sent.entities.length, 50);
  assert.deepEqual(sent.entities.slice(0, 4), ["10.30.0.1", "10.30.0.2", "10.30.0.3", "10.30.0.4"]);
  assert.equal(byText(page.root, "button", "50 source IPs (from Patterns)")?.getAttribute("aria-pressed"), "true");
  assert.ok(page.root.textContent.includes("the first 50 by the list's order, and 8 more"));
  page.close();
});

test("Patterns on a run made before 0.5.0: not flagged is \"–\" with its reason, the flagged columns come from the stored analyses; with no flagged session every pattern is still listed", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  // as 0.4.x stored a run: no run.patterns or app_version, no pattern keys or approvals on its results
  delete A.run.patterns; delete A.run.app_version;
  for (const r of A.run.results) { delete r.patterns; delete r.approved; }
  A.run.at += 1;
  const page = await appPage(A, "patterns", { ui: patternsUi });
  const m = cellsOf(libRow(page, "management_service_access"));
  const dash = find(m[4], (el) => el.localName === "span" && el.textContent === "–");
  assert.equal(dash.getAttribute("title"), REASON.before_050);
  assert.ok(m[3].textContent.includes("3 likely"), "flagged from the stored analyses");
  assert.equal(find(m[5], (el) => el.localName === "span" && el.textContent === "–")?.getAttribute("title"), REASON.before_050);
  assert.ok(m[5].textContent.includes("3 flagged"));
  assert.ok(cellsOf(libRow(page, "horizontal_scanning"))[3].textContent.includes("3 likely"));
  assert.ok(page.card("Patterns").textContent.includes(`Not flagged: – (${REASON.before_050}).`));
  assert.ok(page.card("Patterns").textContent.includes(`Sessions not flagged: – (${REASON.before_050}).`));
  await click(libRow(page, "management_service_access"));
  await settle(8);
  const card = page.card("Pattern: new management-service access");
  assert.equal(bodyRows(tableIn(card, "Sessions with")).length, 3);
  assert.ok(card.textContent.includes(`Sessions not flagged: – (${REASON.before_050}).`));
  // Top source IPs: the flagged ones it knows; for a pattern with no flagged session "–" with the reason, never "none"
  assert.deepEqual(findAll(m[6], (el) => el.localName === "button" && hasClass(el, "fp-mono")).map((el) => el.textContent), ["10.30.0.1", "10.30.0.2", "10.30.0.3"]);
  const vtop = cellsOf(libRow(page, "vertical_scanning"))[6];
  assert.equal(find(vtop, (el) => el.localName === "span" && el.textContent === "–")?.getAttribute("title"), REASON.before_050);
  assert.ok(!vtop.textContent.includes("none"));
  await click(libRow(page, "vertical_scanning"));
  await settle(8);
  const vcard = page.card("Pattern: vertical scanning");
  assert.equal(find(vcard, (el) => el.getAttribute("role") === "status" && !hasClass(el, "fp-warntext"))?.textContent, "No flagged session with this pattern in this run.");
  assert.ok(vcard.textContent.includes(`Sessions not flagged: – (${REASON.before_050}).`));
  // an unflagged session of that run: no Patterns (not flagged) block (no record of its matches)
  const sid = A.run.results.find((r) => r.entity === "10.30.0.4").session_id;
  assert.equal((await A.call("sessionDetail", { sessionId: sid })).listed, null);
  page.close();

  // a run that flags no session: Patterns still lists every pattern, with their not-flagged sessions
  const B = await patternTabs({ outlier: -1 });
  assert.equal(B.run.anomalies.length, 0);
  const p2 = await appPage(B, "patterns", { ui: patternsUi });
  assert.equal(libRows(p2).length, 9);
  const mb = cellsOf(libRow(p2, "management_service_access"));
  assert.equal(mb[3].textContent, "0");
  assert.equal(find(mb[4], (el) => hasClass(el, "fp-notflagged")).textContent, "58 (2 approved hidden)");
  assert.equal(find(cellsOf(libRow(p2, "horizontal_scanning"))[4], (el) => hasClass(el, "fp-notflagged")).textContent, "3");
  assert.ok(p2.card("Patterns").textContent.includes("58 sessions carry a pattern: 0 anomalies, 58 not flagged"));
  p2.close();
});

test("Patterns engine side: the library with Hide approved sources off counts as run.patterns does; on, the approved not-flagged sessions are left out and named; listed_contact with intel on; a run older than 0.4.0 has no counts", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  const run = A.run, index = patternIndex(run);
  const all = patternLibrary(index, { hideApproved: false });
  assert.equal(all.rows.length, run.patterns.rows.length);
  all.rows.forEach((r, i) => {
    const p = run.patterns.rows[i];
    assert.deepEqual([r.key, r.flagged, r.flagged_by_level, r.not_flagged, r.not_flagged_approved, r.sources, r.flagged_sources, r.top_sources.map((s) => s.ip)],
      [p.key, p.flagged, p.flagged_by_level, p.not_flagged, p.not_flagged_approved, p.sources, p.flagged_sources, p.top_sources], p.key);
  });
  assert.deepEqual([all.totals.with_pattern, all.totals.not_flagged, all.totals.anomalies_without_pattern],
    [run.patterns.with_pattern, run.patterns.not_flagged_sessions, run.patterns.anomalies_without_pattern]);
  const hidden = patternLibrary(index, { hideApproved: true }).rows.find((r) => r.key === "management_service_access");
  assert.deepEqual([hidden.not_flagged, hidden.not_flagged_hidden, hidden.not_flagged_approved, hidden.sources], [55, 2, 2, 58]);
  // the drill-down's order: flagged by level then score, then by start; Hide approved leaves the approved ones out
  const list = patternSessions(index, "management_service_access", { hideApproved: true });
  assert.equal(list.length, 58);
  assert.ok(list.slice(0, 3).every((e) => e.flagged) && list.slice(3).every((e) => !e.flagged && !e.approved));
  assert.ok(list.slice(3).every((e, i, a) => i === 0 || a[i - 1].start <= e.start));
  assert.equal(patternSessions(index, "management_service_access", { hideApproved: false }).length, 60);
  // with an intel source on: listed_contact last; flagged from the anomalies' triage, not flagged from results[].intel.o
  const withIntel = structuredClone(run);
  withIntel.intel = { sources: [{ id: "builtin", status: "ok" }] };
  withIntel.anomalies[0].analysis.attack_assessment.patterns.push({ key: "listed_contact", name: "contact with a listed address", evidence: ["x"] });
  withIntel.results.find((r) => r.entity === "10.30.0.9" && !r.types.length).intel = { o: 1 };
  const li = patternLibrary(patternIndex(withIntel), { hideApproved: true });
  assert.deepEqual(li.rows.map((r) => r.key), [...NINE, "listed_contact"]);
  const lc = li.rows.at(-1);
  assert.deepEqual([lc.flagged, lc.not_flagged, lc.sources], [1, 1, 2]);
  // the intel source off: no row
  withIntel.intel.sources[0].status = "off";
  assert.deepEqual(patternLibrary(patternIndex(withIntel)).rows.map((r) => r.key), NINE);
  // a run older than 0.4.0 (format 1): every count "–" (null), with before_040
  const legacy = { ...structuredClone(run), format_version: 1 };
  const old = patternLibrary(patternIndex(legacy));
  assert.equal(old.age, "before_040");
  assert.ok(old.rows.every((r) => r.flagged === null && r.not_flagged === null && r.sources === null));
  // the RPC answers per run: a drill-down page holds at most 50 sessions; an unknown key is refused
  const page = await A.call("patterns", { view: "sessions", key: "management_service_access", limit: 500 });
  assert.equal(page.rows.length, 50);
  await assert.rejects(A.call("patterns", { view: "sessions", key: "nope" }), /unknown pattern nope/);
  // the graph's scope "entities" (showGraph with a list): the sessions of those source IPs only, at most 50 of them
  const g = await A.call("graph", { scope: "entities", entities: ["10.30.0.1", "10.30.0.4"], layout: "columns" });
  const hosts = new Set(g.nodes.filter((nd) => nd.kind === "host" || nd.kind === "session").map((nd) => nd.entity));
  assert.deepEqual([...hosts].sort(), ["10.30.0.1", "10.30.0.4"]);
  const many = await A.call("graph", { scope: "entities", entities: Array.from({ length: 60 }, (_, i) => `10.30.0.${i + 1}`), layout: "columns" });
  const ents = new Set(many.nodes.filter((nd) => nd.kind === "session").map((nd) => nd.entity));
  assert.ok(ents.size <= 50, `at most 50 source IPs: ${ents.size}`);
  const cat = await A.call("patterns", { view: "catalogue" });
  const nov2 = cat.rows.find((r) => r.id === "NOV-002");
  assert.deepEqual(nov2.run, { flagged: 3, not_flagged: 57 });
  assert.deepEqual(cat.rows.find((r) => r.id === "STR-001").thresholds, [["sweep_hosts", 15]]);
});

test("Tile with onClick is a button: Tab reaches it, Enter and Space press it, aria-pressed says whether it is on; without onClick it stays a box; a focus ring in both themes", LIMIT, async () => {
  const { h, render, Tile } = hookUi;
  const { root } = newPage();
  const pressed = [];
  const draw = async (on) => {
    render(h("div", null, h(Tile, { label: "Threat intel", value: "3", note: "listed", onClick: () => pressed.push("intel"), pressed: on }),
      h(Tile, { label: "Sessions", value: "19" })), root);
    await settle();
  };
  await draw(false);
  const order = tabOrder(root);
  assert.equal(order.length, 1, "Tab reaches the clickable tile, not the other");
  const tile = order[0];
  assert.deepEqual([tile.localName, tile.getAttribute("type"), tile.getAttribute("class"), tile.getAttribute("aria-pressed")], ["button", "button", "fp-tile", "false"]);
  assert.equal(accessibleName(tile), "Threat intel 3 listed");
  await press(tile, "Enter");
  await press(tile, " ");
  assert.deepEqual(pressed, ["intel", "intel"]);
  await draw(true);
  assert.equal(tabOrder(root)[0].getAttribute("aria-pressed"), "true");
  const box = find(root, (el) => el.localName === "div" && el.getAttribute("class") === "fp-tile");
  assert.ok(box && !tabOrder(root).includes(box));
  render(null, root);
  // the focus ring: style.css's rule for a focused tile, in the accent colour each theme sets
  const rules = styleSheet().rules;
  const decl = (r, k) => r?.decls.find(([name]) => name === k)?.[1];
  const ring = rules.find((r) => r.selectors.some((x) => x.includes(".fp-tile:focus-visible")));
  assert.ok(ring, "a :focus-visible rule for the tile");
  assert.match(decl(ring, "outline"), /2px solid var\(--accent\)/);
  const accent = (sel) => decl(rules.find((r) => r.selectors.some((x) => x.replace(/\s/g, "") === sel)), "--accent");
  assert.ok(accent(".fp-root") && accent('.fp-root[data-theme="dark"]'), "--accent in both themes");
  assert.notEqual(accent(".fp-root"), accent('.fp-root[data-theme="dark"]'));
});

test("DataTable controlled (sort, onSort): its rows as given, a button in each header that Tab reaches and Enter or Space presses, aria-sort on the th; without onSort it sorts itself as in 0.4.1", LIMIT, async () => {
  const { h, render, DataTable } = hookUi;
  const { root } = newPage();
  const rows = [{ id: "b", n: 1 }, { id: "a", n: 3 }, { id: "c", n: 2 }];
  const columns = [{ key: "id", label: "Id" }, { key: "n", label: "N", num: true }];
  const asked = [];
  render(h(DataTable, { rows, columns, rowKey: (r) => r.id, sort: { key: "n", dir: "desc" }, onSort: (s) => asked.push(s) }), root);
  await settle();
  const ids = () => bodyRows(find(root, (el) => el.localName === "table")).map((tr) => cellsOf(tr)[0].textContent);
  assert.deepEqual(ids(), ["b", "a", "c"], "shown as given");
  const ths = findAll(root, (el) => el.localName === "th");
  assert.deepEqual(ths.map((th) => th.getAttribute("aria-sort")), ["none", "descending"]);
  const buttons = ths.map((th) => find(th, (el) => el.localName === "button"));
  const order = tabOrder(root);
  assert.ok(order.length === buttons.length && order.every((el, i) => el === buttons[i]), `each header's button, in order: ${order.map(nodeName)}`);
  await press(buttons[0], "Enter");
  await press(buttons[1], " ");
  assert.deepEqual(asked, [{ key: "id", dir: "desc" }, { key: "n", dir: "asc" }]);
  assert.deepEqual(ids(), ["b", "a", "c"]);
  // without onSort: no buttons, a header click sorts the rows
  render(h(DataTable, { rows, columns, rowKey: (r) => r.id }), root);
  await settle();
  assert.equal(findAll(root, (el) => el.localName === "th" && find(el, (b) => b.localName === "button")).length, 0);
  await click(findAll(root, (el) => el.localName === "th")[1]);
  assert.deepEqual(ids(), ["a", "c", "b"]);
  assert.equal(findAll(root, (el) => el.localName === "th")[1].getAttribute("aria-sort"), "descending");
  render(null, root);
});

test("split layout (Anomalies): the clicked row keeps the focus while the panel opens; Escape in the panel or the table closes it and gives the focus back to the row; Escape in the filter field leaves it; the panel's heading is never focused by itself", LIMIT, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "anomalies");
  const row = () => bodyRows(find(page.root, (el) => el.localName === "table"))[0];
  const panel = () => find(page.root, (el) => el.localName === "section" && el.hasAttribute("data-split-panel"));
  const open = async () => { row().focus(); await click(row()); await settle(8); };
  await open();
  const sid = row().getAttribute("data-row-key");
  const heading = find(panel(), (el) => el.localName === "h2");
  assert.equal(heading.textContent, sid);
  assert.equal(heading.getAttribute("tabIndex") ?? heading.getAttribute("tabindex"), "-1");
  sameNode(page.document.activeElement, row(), "the row keeps the focus");
  // Escape on a button of the panel
  await press(byText(panel(), "button", "Show source IP in graph"), "Escape");
  assert.ok(panel().textContent.includes("Select a session"));
  sameNode(page.document.activeElement, row(), "focus back on the row after Escape on a panel button");
  // Escape on the row
  await open();
  assert.equal(find(panel(), (el) => el.localName === "h2").textContent, sid);
  await press(row(), "Escape");
  assert.ok(panel().textContent.includes("Select a session"));
  sameNode(page.document.activeElement, row(), "focus back on the row after Escape on the row");
  // Escape in the filter field: the panel stays open
  await open();
  await press(find(page.root, (el) => el.getAttribute("aria-label") === "Filter"), "Escape");
  assert.equal(find(panel(), (el) => el.localName === "h2").textContent, sid);
  page.close();
});

test("session panel: Source IP in Threat IPs (showSource) beside Show source IP in graph, when the page has the Threat IPs tab", LIMIT, async () => {
  const { h, render, SessionPanel } = hookUi;
  const { root } = newPage();
  const asked = [];
  const detail = { collection: "live", doc: { session_id: "10.0.0.7@20261204T090000Z", entity: "10.0.0.7", start: 1, end: 2, signals: [], features: {}, types: [] },
                   anomaly: null, neighbours: null, listed: null, spl: "" };
  render(h(SessionPanel, { detail, onShowGraph: () => {}, onShowSource: (ip) => asked.push(ip) }), root);
  await settle();
  await click(byText(root, "button", "Source IP in Threat IPs"));
  assert.deepEqual(asked, ["10.0.0.7"]);
  assert.ok(byText(root, "button", "Show source IP in graph"));
  render(h(SessionPanel, { detail, onShowGraph: () => {} }), root);
  await settle();
  noNode(byText(root, "button", "Source IP in Threat IPs"), "no Source IP in Threat IPs button without showSource");
  render(null, root);
});

test("Patterns Catalogue (tier 2): every catalogue row with its coverage in words, the patterns it feeds, its thresholds and this run's counts; the coverage filter; the footer", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  const page = await appPage(A, "patterns", { ui: patternsUi });
  await click(byText(page.root, "button", "Catalogue"));
  await settle(6);
  assert.deepEqual(page.sent("patterns"), { view: "catalogue" });
  const table = () => tableIn(page.root, "Detection catalogue");
  const CAT = CATALOGUE;
  assert.equal(bodyRows(table()).length, CAT.rows.length);
  const nov2 = cellsOf(bodyRows(table()).find((tr) => cellsOf(tr)[0].textContent === "NOV-002"));
  assert.equal(nov2[5].textContent, "new management-service access");
  assert.equal(nov2[7].textContent, "3 flagged / 57 not flagged");
  assert.equal(find(nov2[7], (el) => hasClass(el, "fp-notflagged")).getAttribute("title"), NOT_FLAGGED_TITLE);
  const str1 = cellsOf(bodyRows(table()).find((tr) => cellsOf(tr)[0].textContent === "STR-001"));
  assert.equal(str1[6].textContent, "sweep_hosts 15");
  const n = (c) => CAT.rows.filter((r) => r.coverage === c).length;
  assert.ok(page.root.textContent.includes(`${n("covered")} covered · ${n("partly")} partly · ${n("not covered")} not covered · ${n("not checked")} not checked`));
  await click(byText(page.root, "button", "not covered"));
  assert.equal(bodyRows(table()).length, n("not covered"));
  assert.ok(bodyRows(table()).every((tr) => cellsOf(tr)[3].textContent.endsWith("not covered")));
  page.close();
});

test("Patterns empty states: no baseline, then a baseline and no run", LIMIT_SLOW, async () => {
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "patterns-empty" });
  let page = await appPage(A, "patterns", { ui: patternsUi });
  assert.ok(page.root.textContent.includes("No baseline yet"));
  assert.ok(page.root.textContent.includes("Build a baseline first."));
  noNode(tableIn(page.root, "Pattern library"), "no Pattern library without a baseline");
  page.close();
  await A.call("loadFiles", { purpose: "baseline", files: [sessionsFile(capAggs({ servers: 20, days: 2 }))] });
  await A.call("buildBaseline", { mode: "replace" });
  page = await appPage(A, "patterns", { ui: patternsUi });
  assert.ok(page.root.textContent.includes("No detection run yet: load data and Analyse on Data & baseline."));
  page.close();
});

// ---- WP3a fix round: review findings R1-R8 ----
// a table's rows of data (an empty table shows one "No rows" line); a "–" cell's reason (the span that carries it)
const dataRows = (table) => bodyRows(table).filter((tr) => tr.hasAttribute("data-row-key"));
const dashTitleIn = (cell) => find(cell, (n) => n.localName === "span" && n.textContent === "–" && n.hasAttribute("title"))?.getAttribute("title");

test("split layout: Escape in a field of the session panel (the disposition note being typed) leaves the panel open and the typed note as it is; Escape on the panel's buttons still closes it; isEditable", LIMIT, async () => {
  const { isEditable } = hookUi;
  const { document } = newPage();
  const el = (tag, attrs = {}) => { const n = document.createElement(tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); return n; };
  for (const [n, want] of [[el("textarea"), true], [el("select"), true], [el("input"), true], [el("input", { type: "text" }), true],
    [el("input", { type: "search" }), true], [el("input", { type: "number" }), true], [el("input", { type: "checkbox" }), false],
    [el("input", { type: "radio" }), false], [el("button"), false], [el("tr"), false], [el("div", { contenteditable: "true" }), true],
    [el("div", { contenteditable: "false" }), false], [null, false]]) {
    assert.equal(isEditable(n), want, n ? `${n.localName} ${n.getAttribute("type") ?? ""} ${n.getAttribute("contenteditable") ?? ""}` : "null");
  }
  const inside = el("span");
  el("div", { contenteditable: "" }).appendChild(inside);
  assert.equal(isEditable(inside), true, "a child of editable text");
  const { A } = await twoTabs();
  const page = await appPage(A, "anomalies");
  const row = () => bodyRows(find(page.root, (n) => n.localName === "table"))[0];
  const panel = () => find(page.root, (n) => n.localName === "section" && n.hasAttribute("data-split-panel"));
  const heading = () => find(panel(), (n) => n.localName === "h2")?.textContent;
  row().focus();
  await click(row());
  await settle(8);
  const sid = row().getAttribute("data-row-key");
  assert.equal(heading(), sid);
  await type(page.noteBox(), "half-written note");
  await press(page.noteBox(), "Escape");
  assert.equal(heading(), sid, "the panel stays open");
  assert.equal(page.noteBox()?.value, "half-written note", "the typed note is kept");
  sameNode(page.document.activeElement, page.noteBox(), "the note box keeps the focus");
  // a button of the panel: Escape closes it and the focus goes back to the row
  await press(byText(panel(), "button", "Show source IP in graph"), "Escape");
  assert.ok(panel().textContent.includes("Select a session"));
  sameNode(page.document.activeElement, row(), "focus back on the row");
  page.close();
});

test("Patterns drill-down: another pattern, or Hide approved sources, starts at its first page with nothing of the pattern before shown while its answer is awaited, and asks for no other page", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  const page = await appPage(A, "patterns", { ui: patternsUi });
  const sessionCalls = () => page.calls.filter((c) => c.method === "patterns" && c.args.view === "sessions").map((c) => `${c.args.key}@${c.args.offset}${c.args.hideApproved ? "" : " all"}`);
  const status = (card) => find(card, (n) => n.getAttribute("role") === "status")?.textContent;
  const rows = (card) => dataRows(tableIn(card, "Sessions with"));
  const mgmt = () => page.card("Pattern: new management-service access");
  await click(libRow(page, "management_service_access"));
  await settle(8);
  await click(byText(mgmt(), "button", "Next 50"));
  await settle(6);
  assert.equal(rows(mgmt()).length, 8);
  assert.equal(status(mgmt()), "Sessions 51-58 of 58 · 2 not-flagged sessions from approved sources hidden");
  // another pattern while its answer is held: its title, no rows, "Loading…"; one request, at its first page
  const n0 = sessionCalls().length;
  page.holds.add("patterns");
  await click(libRow(page, "horizontal_scanning"));
  await settle(8);
  const hs = () => page.card("Pattern: horizontal scanning");
  assert.ok(hs());
  noNode(mgmt(), "the card of the pattern before is gone");
  assert.equal(rows(hs()).length, 0, "none of the pattern before's rows");
  assert.equal(status(hs()), "Loading…");
  assert.ok(!hs().textContent.includes("10.30.0.53"));
  await page.release();
  assert.deepEqual(sessionCalls().slice(n0), ["horizontal_scanning@0"]);
  assert.deepEqual(rows(hs()).map((tr) => cellsOf(tr)[0].textContent), ["10.30.0.1", "10.30.0.2", "10.30.0.3"]);
  assert.equal(status(hs()), "Sessions 1-3 of 3");
  // Hide approved sources turned off on page 2: the first page of the whole list, one request
  await click(libRow(page, "management_service_access"));
  await settle(8);
  await click(byText(mgmt(), "button", "Next 50"));
  await settle(6);
  const n1 = sessionCalls().length;
  page.holds.add("patterns");
  await toggle(hideBox(page));
  await settle(8);
  assert.equal(rows(mgmt()).length, 0);
  assert.equal(status(mgmt()), "Loading…");
  await page.release();
  assert.deepEqual(sessionCalls().slice(n1), ["management_service_access@0 all"]);
  assert.equal(status(mgmt()), "Sessions 1-50 of 60");
  assert.equal(rows(mgmt()).length, 50);
  page.close();
});

test("keyboard: Close on the drill-down gives the focus back to the pattern's row; a not-flagged session opened from it shows in All sessions with its row, to which Escape gives the focus back; a session whose row the filter hides: Escape puts the focus on the table", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  const page = await appPage(A, "patterns", { ui: patternsUi });
  const card = () => page.card("Pattern: new management-service access");
  await press(libRow(page, "management_service_access"), "Enter");
  await settle(8);
  assert.ok(card(), "Enter on the row opens the drill-down");
  await press(byText(card(), "button", "Close"), "Enter");
  await settle(4);
  noNode(card(), "the drill-down is closed");
  sameNode(page.document.activeElement, libRow(page, "management_service_access"), "focus back on the pattern's row after Close");
  // a not-flagged session opened from the drill-down with the keyboard
  await press(libRow(page, "management_service_access"), "Enter");
  await settle(8);
  const tr = bodyRows(tableIn(card(), "Sessions with")).find((x) => cellsOf(x)[0].textContent === "10.30.0.4");
  const sid = tr.getAttribute("data-row-key");
  await press(tr, "Enter");
  await settle(8);
  assert.equal(page.selected().replace(/\d+$/, ""), "Anomalies");
  assert.equal(byText(page.root, "button", "All sessions").getAttribute("aria-pressed"), "true", "every session shown: its row is in the table");
  const table = () => find(page.root, (n) => n.localName === "table" && n.parentNode && hasClass(n.parentNode, "fp-table-wrap"));
  const rowOf = () => bodyRows(table()).find((x) => x.getAttribute("data-row-key") === sid);
  assert.ok(rowOf(), "its row");
  const panel = () => find(page.root, (n) => n.localName === "section" && n.hasAttribute("data-split-panel"));
  assert.equal(find(panel(), (n) => n.localName === "h2").textContent, sid);
  await press(byText(panel(), "button", "Show source IP in graph"), "Escape");
  assert.ok(panel().textContent.includes("Select a session"));
  sameNode(page.document.activeElement, rowOf(), "focus back on the session's row");
  // the filter hides its row: Escape gives the focus to the table, never to the page
  await click(rowOf());
  await settle(8);
  await type(find(page.root, (n) => n.getAttribute("aria-label") === "Filter"), "horizontal_scanning");
  noNode(rowOf(), "the filter hides the row");
  assert.equal(find(panel(), (n) => n.localName === "h2").textContent, sid);
  await press(byText(panel(), "button", "Show source IP in graph"), "Escape");
  assert.ok(panel().textContent.includes("Select a session"));
  sameNode(page.document.activeElement, table(), "focus on the table when the row is not in it");
  assert.equal(table().getAttribute("tabindex") ?? table().getAttribute("tabIndex"), "-1");
  assert.ok(!tabOrder(page.root).includes(table()), "the table is not a tab stop");
  page.close();
});

test("Patterns on a run made before 0.4.0: every count, the top source IPs and the confirmed rate are \"–\" with its reason, never \"none\" or 0; the drill-down says \"Sessions: –\" with it", LIMIT_SLOW, async () => {
  const A = await patternTabs();
  A.run.format_version = 1;
  A.run.at += 1;
  const lib = patternLibrary(patternIndex(A.run));
  assert.ok(lib.rows.every((r) => r.top_sources === null), "no top source IPs known");
  const page = await appPage(A, "patterns", { ui: patternsUi });
  const dashTitle = dashTitleIn;
  for (const key of ["management_service_access", "vertical_scanning"]) {
    const c = cellsOf(libRow(page, key));
    for (const [i, name] of [[3, "Flagged"], [4, "Not flagged"], [5, "Source IPs"], [6, "Top source IPs"], [8, "Confirmed"]]) {
      assert.equal(dashTitle(c[i]), REASON.before_040, `${key}: ${name}`);
    }
    assert.ok(!c[6].textContent.includes("none"));
  }
  const text = page.card("Patterns").textContent;
  assert.ok(text.includes(`Counts: – (${REASON.before_040}).`), text);
  assert.ok(text.includes(`Sessions: – (${REASON.before_040}).`));
  assert.ok(!text.includes("Sessions not flagged"));
  await click(libRow(page, "management_service_access"));
  await settle(8);
  const card = page.card("Pattern: new management-service access");
  assert.equal(find(card, (n) => n.getAttribute("role") === "status")?.textContent, `Sessions: – (${REASON.before_040}).`);
  assert.ok(!card.textContent.includes("No session with this pattern"));
  assert.ok(!card.textContent.includes("Sessions not flagged"));
  assert.equal(dataRows(tableIn(card, "Sessions with")).length, 0);
  page.close();
});

test("Patterns drill-down Evidence: a \"–\" says why: no document read (listed_contact), the document not found, no match in the stored document, no evidence line in the assessment", LIMIT_SLOW, async () => {
  // the worker's codes
  const unflagged = { flagged: false };
  assert.deepEqual(sessionEvidence({ flagged: true }, "horizontal_scanning", { analysis: { attack_assessment: { patterns: [] } } }, null), { evidence: null, evidence_reason: "no_line" });
  assert.deepEqual(sessionEvidence(unflagged, "listed_contact", null, undefined, { read: false }), { evidence: null, evidence_reason: "not_read" });
  assert.deepEqual(sessionEvidence(unflagged, "management_service_access", null, undefined), { evidence: null, evidence_reason: "not_found" });
  assert.deepEqual(sessionEvidence(unflagged, "management_service_access", null, { signals: [], features: {} }), { evidence: null, evidence_reason: "no_match" });
  // the page: a run with an intel source on, 10.30.0.9 unflagged with a permitted contact to a listed address
  const A = await patternTabs();
  A.run.intel = { sources: [{ id: "builtin", status: "ok" }] };
  A.run.anomalies.find((a) => a.entity === "10.30.0.1").analysis.attack_assessment.patterns.push({ key: "listed_contact", name: "contact with a listed address", evidence: ["listed x"] });
  A.run.results.find((r) => r.entity === "10.30.0.9" && !r.types.length).intel = { o: 1 };
  // 10.30.0.2's assessment holds no evidence line for the management pattern
  const a2 = A.run.anomalies.find((a) => a.entity === "10.30.0.2");
  a2.analysis.attack_assessment.patterns.find((p) => p.key === "management_service_access").evidence = [];
  A.run.at += 1;
  // 10.30.0.4's document not stored; 10.30.0.7's stored document no longer matches (another tab's run replaced it)
  const sidOf = (ip) => A.run.results.find((r) => r.entity === ip && !r.types.length).session_id;
  const gone = sidOf("10.30.0.4"), replaced = sidOf("10.30.0.7");
  const reads = [];
  const getDocs = A.db.getDocs.bind(A.db);
  A.db.getDocs = async (name, ids) => {
    reads.push([name, ids.length]);
    const docs = await getDocs(name, ids);
    return ids.map((sid, i) => (sid === gone ? undefined : sid === replaced ? { ...docs[i], signals: [] } : docs[i]));
  };
  const page = await appPage(A, "patterns", { ui: patternsUi });
  const evidence = (card, ip) => cellsOf(bodyRows(tableIn(card, "Sessions with")).find((tr) => cellsOf(tr)[0].textContent === ip))[4];
  const dashTitle = dashTitleIn;
  await click(libRow(page, "listed_contact"));
  await settle(8);
  let card = page.card("Pattern: contact with a listed address");
  assert.equal(evidence(card, "10.30.0.1").textContent, "listed x");
  assert.equal(dashTitle(evidence(card, "10.30.0.9")), EVIDENCE_REASON.not_read);
  assert.ok(EVIDENCE_REASON.not_read.includes("Threat intel section"));
  assert.deepEqual(reads, [], "no document read for listed_contact");
  await click(libRow(page, "management_service_access"));
  await settle(8);
  card = page.card("Pattern: new management-service access");
  assert.equal(dashTitle(evidence(card, "10.30.0.4")), EVIDENCE_REASON.not_found);
  assert.equal(dashTitle(evidence(card, "10.30.0.7")), EVIDENCE_REASON.no_match);
  assert.equal(dashTitle(evidence(card, "10.30.0.2")), EVIDENCE_REASON.no_line);
  assert.equal(evidence(card, "10.30.0.8").textContent, "New admin service permitted for this source IP: 3389/tcp (RDP port)");
  assert.equal(evidence(card, "10.30.0.1").textContent, "New admin service permitted for this source IP: 22/tcp (SSH port)");
  // four different titles, none of them the old one-size "document was not found" for every case
  assert.equal(new Set(Object.values(EVIDENCE_REASON)).size, 4);
  page.close();
});

// ---- 0.5.0 Threat IPs (spec 2.2, user answer 4; WP3b) ----

// The Threat IPs tab's hand-built run (the worker's rollup, src/worker/threats.js, over it; no detection): two days from
// 2026-12-01, Sources "all", a baseline built from internal source IPs only.
//  10.0.0.1  suspected/5, OUTLIER + CLUSTER C1 (with 10.0.0.8): lateral movement and horizontal scanning; a fully blocked 445
//            edge then a permitted new 3389 edge; a rare external peer 203.0.113.5 and an upload to QPEER (a destination
//            holding a quote and a pipe); its second session is not flagged (the routine pattern); returning
//  10.0.0.6  likely/9 (OUTLIER), campaign R1; returning
//  10.0.0.8  possible/2 (CLUSTER C1), a beacon to 198.51.100.50 and an upload to 192.0.2.77; returning
//  10.0.0.2  not flagged, vertical scanning, approved on its day; thin history
//  10.0.0.3  not flagged, the routine pattern only, a rare external peer (not an anomaly); new in a known /24
//  10.0.5.4  not flagged, broad discovery (tile 8's one source); new
//  198.51.100.7  an external source, not flagged: outside the baseline's scope
//  QSRC      a source holding a quote and a pipe (no address, so external), not flagged: outside the baseline's scope
//  10.0.0.99 a contact-only row: its permitted contact with a listed address was found outside an analysed session
const TD0 = Date.UTC(2026, 11, 1) / 1000, TDAY = 86400;
const QSRC = '10.0.0.66"|outputlookup x', QPEER = '203.0.113.9" | delete';
const tStamp = (t) => new Date(t * 1000).toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
const tEdge = (dst, service, flows, blocked, first, more = {}) => ({ dst, service, internal: dst.startsWith("10."), flows, blocked, sent: 0, rcvd: 0,
  first, last: first + 60, iv_mean: 0, iv_cv: null, ...more });
const tAgg = (entity, start, end, edges, more = {}) => ({ v: 2, session_id: `${entity}@${tStamp(start)}`, entity, start, end,
  flows: edges.reduce((n, e) => n + e.flows, 0), truncated: 0, burst: 1, edges, ...more });
const tResult = (g, more = {}) => ({ session_id: g.session_id, entity: g.entity, start: g.start, end: g.end, nn_score: 0.9, own_history_score: null,
  types: [], cluster: null, signals: [], flows: g.flows, ...more });
const tAnomaly = (g, { types = ["OUTLIER"], level, score, patterns = [], exec = "likely_scripted", cluster = null, signals = [], features = {}, campaign } = {}) => ({
  session_id: g.session_id, entity: g.entity, start: g.start, end: g.end, types, cluster, signals, features, nn_score: 0.5,
  analysis: { attack_assessment: { level, score, patterns: patterns.map((key) => ({ key })) }, execution: { class: exec } }, ...(campaign ? { campaign } : {}) });

/**
 * The run (and its aggregates). extra: that many more unflagged internal source IPs (10.1.x.y, one session each);
 * over: fields of the run replaced; days: the sessions spread over that many days (2: the change line's 2 whole UTC days;
 * 1: only the sessions of the first day, one whole day); mix: six more source IPs, so that every figure of the tile notes
 * differs from the others (a note that shows one figure in another's place fails; WP3b fix round, review R5):
 *  10.0.0.12 suspected/4 (OUTLIER), on the second day; 10.0.0.13 and 10.0.0.14 possible (OUTLIER), on the first day;
 *  10.0.0.15 not flagged, the routine pattern only and a rare external peer (not an anomaly), first day;
 *  10.0.0.16 and 10.0.0.17 not flagged, a non-routine pattern each, approved on their day, second day; all six returning.
 * Tile 2 then reads 1 likely, 2 suspected, 3 possible, 6 flagged; tile 8: 1 (10.0.5.4), routine 2, approved 3; tile 9: 1
 * flagged, 2 unflagged.
 */
function threatRun({ extra = 0, over = {}, days = 2, mix = false } = {}) {
  const S1 = tAgg("10.0.0.1", TD0 + 1000, TD0 + 1500, [
    tEdge("10.0.0.9", "445/tcp", 6, 6, TD0 + 1000, { sent: 100 }),
    tEdge("203.0.113.5", "443/tcp", 6, 0, TD0 + 1000, { sent: 5000, rcvd: 700 }),
    tEdge("10.0.0.9", "3389/tcp", 8, 2, TD0 + 1200, { sent: 200, rcvd: 300 }),
    tEdge(QPEER, "443/tcp", 4, 0, TD0 + 1300, { sent: 9000 }),
  ], { truncated: 5, truncated_open: true, burst: 3 });
  const S2 = tAgg("10.0.0.1", TD0 + TDAY + 100, TD0 + TDAY + 400, [tEdge("10.0.0.10", "445/tcp", 5, 0, TD0 + TDAY + 100), tEdge("10.0.0.11", "445/tcp", 5, 0, TD0 + TDAY + 110)]);
  const SB = tAgg("10.0.0.2", TD0 + 3600, TD0 + 3700, [tEdge("10.0.0.20", "22/tcp", 12, 0, TD0 + 3600)]);
  const SC = tAgg("10.0.0.3", TD0 + 7200, TD0 + 7300, [tEdge("198.51.100.99", "443/tcp", 9, 0, TD0 + 7200, { sent: 70 })]);
  const SE = tAgg("10.0.5.4", TD0 + TDAY + 5000, TD0 + TDAY + 5100, [tEdge("10.0.0.21", "135/tcp", 7, 1, TD0 + TDAY + 5000)]);
  const SF = tAgg("10.0.0.6", TD0 + TDAY + 7000, TD0 + TDAY + 9000, [tEdge("10.0.0.22", "445/tcp", 10, 4, TD0 + TDAY + 7000)], { burst: 2 });
  const SG = tAgg("198.51.100.7", TD0 + 600, TD0 + 660, [tEdge("10.0.0.23", "443/tcp", 4, 3, TD0 + 600), tEdge("10.0.0.24", "22/tcp", 6, 0, TD0 + 640)]);
  const SH = tAgg("10.0.0.8", TD0 + 1100, TD0 + 1400, [tEdge("198.51.100.50", "443/tcp", 3, 0, TD0 + 1100, { sent: 30 }), tEdge("192.0.2.77", "443/tcp", 5, 0, TD0 + 1150, { sent: 800 })]);
  const SQ = tAgg(QSRC, TD0 + TDAY + 200, TD0 + TDAY + 300, [tEdge("10.0.0.25", "443/tcp", 6, 0, TD0 + TDAY + 200)]);
  const spread = (i) => TD0 + ((i * 3607) % (days * TDAY - 4000));
  const more = Array.from({ length: extra }, (_, i) => tAgg(`10.1.${Math.floor(i / 250)}.${(i % 250) + 1}`, spread(i), spread(i) + 120,
    [tEdge(`10.2.0.${(i % 200) + 1}`, "443/tcp", 5 + (i % 7), 0, spread(i))]));
  // the days after the second: one session of 10.0.0.2 a day, so the sessions cover them
  const late = Array.from({ length: Math.max(0, days - 2) }, (_, d) => tAgg("10.0.0.2", TD0 + (d + 2) * TDAY + 600, TD0 + (d + 2) * TDAY + 700, [tEdge("10.0.0.20", "22/tcp", 6, 0, TD0 + (d + 2) * TDAY + 600)]));
  const lastDay = tAgg("10.0.0.3", TD0 + days * TDAY - 900, TD0 + days * TDAY - 10, [tEdge("10.0.0.30", "443/tcp", 5, 0, TD0 + days * TDAY - 900)]);
  const MS = tAgg("10.0.0.12", TD0 + TDAY + 20000, TD0 + TDAY + 20300, [tEdge("10.0.0.40", "22/tcp", 6, 0, TD0 + TDAY + 20000)]);
  const MP1 = tAgg("10.0.0.13", TD0 + 20000, TD0 + 20300, [tEdge("10.0.0.41", "443/tcp", 5, 0, TD0 + 20000)]);
  const MP2 = tAgg("10.0.0.14", TD0 + 21000, TD0 + 21300, [tEdge("10.0.0.42", "443/tcp", 5, 0, TD0 + 21000)]);
  const MR = tAgg("10.0.0.15", TD0 + 22000, TD0 + 22100, [tEdge("198.51.100.98", "443/tcp", 7, 0, TD0 + 22000)]);
  const MA1 = tAgg("10.0.0.16", TD0 + TDAY + 21000, TD0 + TDAY + 21100, [tEdge("10.0.0.43", "22/tcp", 5, 0, TD0 + TDAY + 21000)]);
  const MA2 = tAgg("10.0.0.17", TD0 + TDAY + 22000, TD0 + TDAY + 22100, [tEdge("10.0.0.44", "135/tcp", 5, 0, TD0 + TDAY + 22000)]);
  const mixed = mix ? [MS, MP1, MP2, MR, MA1, MA2] : [];
  const all = [S1, S2, SB, SC, SE, SF, SG, SH, SQ, ...more, ...late, lastDay, ...mixed];
  const aggs = days === 1 ? all.filter((g) => g.start < TD0 + TDAY) : all;
  const kept = new Set(aggs.map((g) => g.session_id));
  const c1 = { id: "C1", hosts: ["10.0.0.1", "10.0.0.8"] };
  const anomalies = [
    tAnomaly(S1, { types: ["OUTLIER", "CLUSTER"], level: "suspected", score: 5, patterns: ["lateral_movement", "horizontal_scanning"], cluster: c1,
                   signals: [{ kind: "rare_external_peer", details: ["203.0.113.5"] }], features: { upload_dsts: [QPEER] } }),
    tAnomaly(SF, { level: "likely", score: 9, patterns: ["restricted_service_targeting"], exec: "mixed_unknown", campaign: "R1" }),
    tAnomaly(SH, { types: ["CLUSTER"], level: "possible", score: 2, cluster: c1, exec: "consistent_with_interactive",
                   features: { external_beacon_dsts: ["198.51.100.50"], upload_dsts: ["192.0.2.77"] } }),
    ...(mix ? [tAnomaly(MS, { level: "suspected", score: 4, patterns: ["vertical_scanning"] }), tAnomaly(MP1, { level: "possible", score: 2 }),
               tAnomaly(MP2, { level: "possible", score: 1 })] : []),
  ];
  const results = [
    tResult(S1, { types: ["OUTLIER", "CLUSTER"], cluster: "C1", signals: ["rare_external_peer", "horizontal_sweep"], patterns: ["horizontal_scanning", "lateral_movement"] }),
    tResult(S2, { signals: ["novel_service"], patterns: ["management_service_access"] }),
    tResult(SB, { signals: ["vertical_scan"], patterns: ["vertical_scanning"], approved: true }),
    tResult(SC, { signals: ["novel_service", "rare_external_peer"], patterns: ["management_service_access"] }),
    tResult(SE, { signals: ["broad_discovery"], patterns: ["broad_discovery"] }),
    tResult(SF, { types: ["OUTLIER"], signals: ["blocked_admin_fanout"], patterns: ["restricted_service_targeting"] }),
    tResult(SG), tResult(SH, { types: ["CLUSTER"], cluster: "C1", signals: ["periodic_beacon"] }), tResult(SQ),
    ...more.map((g) => tResult(g)), ...late.map((g) => tResult(g)), tResult(lastDay),
    ...(mix ? [tResult(MS, { types: ["OUTLIER"], signals: ["vertical_scan"], patterns: ["vertical_scanning"] }), tResult(MP1, { types: ["OUTLIER"] }),
               tResult(MP2, { types: ["OUTLIER"] }), tResult(MR, { signals: ["novel_service", "rare_external_peer"], patterns: ["management_service_access"] }),
               tResult(MA1, { signals: ["vertical_scan"], patterns: ["vertical_scanning"], approved: true }),
               tResult(MA2, { signals: ["broad_discovery"], patterns: ["broad_discovery"], approved: true })] : []),
  ].filter((r) => kept.has(r.session_id));
  const run = {
    at: Date.UTC(2026, 11, 3, 9), format_version: 2, app_version: "0.5.0", sessions: results.length,
    session_params: { internal_nets: CFG.internal_nets, sources: "all", idle_gap: 1800, window: 900, min_flows: 5 },
    source: { kind: "files" }, learned: 0, anomalies: anomalies.filter((a) => kept.has(a.session_id)), results, patterns: { v: 1 }, thresholds: { outlier: 0.8, cluster: 0.95 },
    source_baseline: { "10.0.0.1": [5, 1, TD0 - 100], "10.0.0.2": [1, 1, TD0 - 200], "10.0.0.3": [0, 1, null], "10.0.5.4": [0, 0, null],
                       "10.0.0.6": [4, 1, TD0 - 50], "198.51.100.7": [0, 0, null], "10.0.0.8": [3, 1, TD0 - 10], [QSRC]: [0, 0, null], "10.0.0.99": [2, 1, TD0 - 300],
                       ...Object.fromEntries(more.map((g) => [g.entity, [4, 1, TD0 - 1000]])), ...Object.fromEntries(mixed.map((g) => [g.entity, [5, 1, TD0 - 400]])) },
    source_baseline_params: { sources: "internal", min_history: 3 },
    intel: { sources: [{ id: "builtin", status: "ok" }], contacts: { status: "ok" }, listed: { "203.0.113.200": [0] }, common: {},
             hits: [{ addr: "203.0.113.200", peer: "10.0.0.99", dir: "out", usable: true, outcome: "permitted", flows: 3, blocked: 0, sent: 100, rcvd: 0,
                      first: TD0 + 500, last: TD0 + 900, window: "range", service: "443/tcp" }] },
    ...over,
  };
  return { run, aggs };
}
let threatDb = 0;
/** An engine holding the hand-built run (threatRun's options), as if detection had made it. */
async function threatHost(opts = {}) {
  const A = new EngineHost(() => {});
  await A.call("init", { dbName: `threats-ui-${threatDb++}` });
  const { run, aggs } = threatRun(opts);
  A.run = run;
  A.runAggs = new Map(aggs.map((g) => [g.session_id, g]));
  return A;
}
const srcTable = (page) => tableIn(page.root, "Source IPs");
// typed text is sent after a 150 ms pause (Threat IPs' and Destinations' search fields)
const pause = async () => { await new Promise((res) => setTimeout(res, 200)); await settle(8); };
const searchFor = async (field, text) => { await type(field, text); await pause(); };
const srcIps = (page) => bodyRows(srcTable(page)).filter((tr) => tr.hasAttribute("data-row-key")).map((tr) => tr.getAttribute("data-row-key"));
const srcRow = (page, ip) => bodyRows(srcTable(page)).find((tr) => tr.getAttribute("data-row-key") === ip);
const showSelect = (page) => find(page.root, (el) => el.localName === "select" && el.getAttribute("aria-label") === "Show");
const tileOf = (page, label) => find(page.root, (el) => hasClass(el, "fp-tile") && find(el, (x) => hasClass(x, "label"))?.textContent === label);
const tileParts = (page, label) => {
  const t = tileOf(page, label);
  const part = (c) => find(t, (x) => hasClass(x, c))?.textContent ?? null;
  return { value: part("value"), note: part("note"), button: t.localName === "button", pressed: t.getAttribute("aria-pressed") };
};
const statusLine = (page, card) => find(card || page.root, (el) => el.getAttribute("role") === "status" && /^showing |^Loading/.test(el.textContent))?.textContent;
const panelCard = (page) => find(page.root, (el) => el.localName === "section" && el.hasAttribute("data-split-panel"));
const linkIn = (node, text) => find(node, (el) => el.localName === "a" && el.textContent === text);
/** The environment inside Splunk Web as the page makes it (src/ui/env.js), for its search links. */
function splunkWebEnv() {
  const keep = { window: globalThis.window, location: globalThis.location };
  globalThis.window = { $C: { LOCALE: "en-US", APP: "fortiprint", MRSPARKLE_ROOT_PATH: "", MRSPARKLE_PORT_NUMBER: "8000", USERNAME: "tester" } };
  globalThis.location = { pathname: "/en-US/app/fortiprint/fortiprint", href: "http://127.0.0.1:8000/en-US/app/fortiprint/fortiprint", port: "8000", hash: "" };
  try { return splunkEnv(); } finally { Object.assign(globalThis, keep); }
}

test("Threat IPs: the header and its notes, the nine tiles with their notes (tiles 8 and 9 included) and clicks, the Show options", LIMIT_SLOW, async () => {
  const A = await threatHost();
  const page = await appPage(A, "threats", { ui: threatsUi });
  const text = () => page.root.textContent;
  assert.equal(page.selected(), "Threat IPs");
  assert.ok(text().includes(threatsLimits(A.run, CFG)));
  assert.ok(threatsLimits(A.run, CFG).includes("Only the first 15 minutes of each session is analysed") && threatsLimits(A.run, CFG).includes("Sessions under 5 flows"));
  // Sources "all" with external source IPs: no "not loaded" note; the baseline built from internal ones says what that means
  assert.ok(!text().includes(SOURCES_INTERNAL_NOTE));
  assert.ok(text().includes(BASELINE_INTERNAL_NOTE));
  // the change: the sessions cover 2 whole UTC days (2026-12-01 00:10 to 2026-12-02 23:59:50); both charts shade the halves
  // and name them in UTC; tiles 1, 2 and 4 carry the change line
  assert.equal(findAll(page.root, (el) => el.localName === "p" && el.textContent.endsWith("Shaded: the compared halves, first 2026-12-01 and second 2026-12-02 (UTC).")).length, 2);
  // the tiles: the scope All (the run has external source IPs: 198.51.100.7 and QSRC)
  assert.deepEqual(tileParts(page, "Source IPs"), { value: "8", note: "2 external · +1 with listed contacts only · +0 (+0%) second half vs first half", button: true, pressed: "false" });
  assert.deepEqual(tileParts(page, "Likely or suspected"), { value: "2", note: "1 likely (firewall-only) · 1 suspected · 1 possible · 3 flagged · +0 (+0%) second half vs first half", button: true, pressed: "false" });
  // 10.0.5.4 new, 10.0.0.3 new in a known /24; the two external sources are outside the baseline's scope, not new
  assert.deepEqual(tileParts(page, "New vs baseline"), { value: "2", note: "returning 3 · thin history 2 · new in a known /24 1 · 2 outside the baseline's scope (not counted)", button: true, pressed: "false" });
  // 101 analysed flows, at least (a session's window ended while its flows went on): 63 started on the first day, 38 on the second
  assert.equal(tileParts(page, "Analysed flows").value, "at least 101");
  assert.equal(tileParts(page, "Analysed flows").note, "+5 after the window (counted, not analysed) · -25 (-40%) second half vs first half");
  assert.equal(tileParts(page, "Analysed flows").button, false);
  assert.deepEqual(tileParts(page, "Blocked share"), { value: "15.8%", note: "16 blocked flows", button: false, pressed: null });
  assert.equal(tileParts(page, "Likely or suspected with blocked flows").value, "2");
  assert.equal(tileParts(page, "Likely or suspected with blocked flows").note, "1 then had a new permitted service in the same session · a deny is a standing rule, not a reaction");
  assert.equal(tileParts(page, "Threat intel").value, "1");
  // tile 8: never flagged with a non-routine pattern, approved sources left out (10.0.5.4); the routine-only 10.0.0.3 and
  // the approved 10.0.0.2 in its note
  assert.deepEqual(tileParts(page, "Patterns, not flagged"), { value: "1", note: "+1 first admin or database port access (routine) · 1 approved sources left out", button: true, pressed: "false" });
  // tile 9: flagged sources with a rare external peer in a flagged session (10.0.0.1); 10.0.0.3 had one unflagged
  assert.deepEqual(tileParts(page, "Rare external peers"), { value: "1", note: "1 unflagged source IPs also had one (not anomalies)", button: true, pressed: "false" });
  // the default view: flagged or intel (the three flagged source IPs and the contact-only row)
  assert.equal(showSelect(page).value, "flagged_or_intel");
  assert.deepEqual(srcIps(page), ["10.0.0.6", "10.0.0.1", "10.0.0.8", "10.0.0.99"]);
  assert.equal(statusLine(page), "showing 4 of 4");
  // the Show options, External among them (the run has external source IPs); each a filter in the worker
  assert.deepEqual(findAll(showSelect(page), (el) => el.localName === "option").map((o) => o.textContent),
    ["Flagged or intel", "Likely or suspected", "Flagged", "Intel", "Listed, not usable", "Patterns, not flagged", "New", "All", "External"]);
  const expect = { likely_suspected: ["10.0.0.6", "10.0.0.1"], flagged: ["10.0.0.6", "10.0.0.1", "10.0.0.8"], intel: ["10.0.0.99"], listed_not_usable: [],
    patterns_not_flagged: ["10.0.5.4"], new: ["10.0.5.4", "10.0.0.3"], external: ["198.51.100.7", QSRC] };
  for (const [v, ips] of Object.entries(expect)) {
    await choose(showSelect(page), v);
    await settle(6);
    assert.deepEqual(srcIps(page), ips, v);
    assert.equal(page.sent("threatSources").show, v);
  }
  // a tile's click is its Show option (pressed while it is on); again: back to the default
  await click(tileOf(page, "Patterns, not flagged"));
  await settle(6);
  assert.equal(showSelect(page).value, "patterns_not_flagged");
  assert.equal(tileParts(page, "Patterns, not flagged").pressed, "true");
  await click(tileOf(page, "Source IPs"));
  await settle(6);
  assert.equal(showSelect(page).value, "all");
  assert.equal(srcIps(page).length, 9, "8 analysed and 1 contact-only");
  assert.equal(tileParts(page, "Source IPs").pressed, "true");
  await click(tileOf(page, "Source IPs"));
  await settle(6);
  assert.equal(showSelect(page).value, "flagged_or_intel");
  // tile 9 takes the focus to Listed and rare addresses
  await click(tileOf(page, "Rare external peers"));
  assert.ok(find(page.root, (el) => el === page.document.activeElement && el.textContent.startsWith("Listed and rare addresses")), "the focus is on Listed and rare addresses");
  // the activity charts (placeholders here): both, with their Table views
  const charts = (globalThis.fpCharts || []).filter((c) => /^(Source IPs|Flows) over time/.test(c.label));
  assert.ok(charts.some((c) => c.option.kind === "sources") && charts.some((c) => c.option.kind === "flows"));
  page.close();
});

test("Threat IPs tile notes: every figure in its own place (a run whose note figures all differ: tile 2 likely 1, suspected 2, possible 3, flagged 6; tile 8 routine 2, approved 3; tile 9 unflagged 2)", LIMIT_SLOW, async () => {
  const A = await threatHost({ mix: true });
  const page = await appPage(A, "threats", { ui: threatsUi });
  // tile 1: 14 analysed (8 and the six), 2 external, 1 contact-only; 8 source IPs on each day
  assert.deepEqual(tileParts(page, "Source IPs"), { value: "14", note: "2 external · +1 with listed contacts only · +0 (+0%) second half vs first half", button: true, pressed: "false" });
  // tile 2: likely 10.0.0.6; suspected 10.0.0.1 and 10.0.0.12; possible 10.0.0.8, 10.0.0.13 and 10.0.0.14; 6 flagged. The
  // change: 10.0.0.1 on the first day, 10.0.0.6 and 10.0.0.12 on the second
  assert.deepEqual(tileParts(page, "Likely or suspected"), { value: "3", note: "1 likely (firewall-only) · 2 suspected · 3 possible · 6 flagged · +1 (+100%) second half vs first half", button: true, pressed: "false" });
  // tile 3: the six are returning (9 in all)
  assert.deepEqual(tileParts(page, "New vs baseline"), { value: "2", note: "returning 9 · thin history 2 · new in a known /24 1 · 2 outside the baseline's scope (not counted)", button: true, pressed: "false" });
  // tile 8: 10.0.5.4 only; routine only 10.0.0.3 and 10.0.0.15; approved 10.0.0.2, 10.0.0.16 and 10.0.0.17
  assert.deepEqual(tileParts(page, "Patterns, not flagged"), { value: "1", note: "+2 first admin or database port access (routine) · 3 approved sources left out", button: true, pressed: "false" });
  // tile 9: 10.0.0.1 (flagged, in a flagged session); unflagged with one: 10.0.0.3 and 10.0.0.15
  assert.deepEqual(tileParts(page, "Rare external peers"), { value: "1", note: "2 unflagged source IPs also had one (not anomalies)", button: true, pressed: "false" });
  // tile 6: 10.0.0.1 and 10.0.0.6 (10.0.0.12 had no blocked flow); 10.0.0.1 then had a new permitted service
  assert.equal(tileParts(page, "Likely or suspected with blocked flows").value, "2");
  assert.ok(tileParts(page, "Likely or suspected with blocked flows").note.startsWith("1 then had a new permitted service"));
  // the Show options of tiles 2 and 8 list those source IPs
  await click(tileOf(page, "Likely or suspected"));
  await settle(6);
  assert.deepEqual(srcIps(page), ["10.0.0.6", "10.0.0.1", "10.0.0.12"]);
  await click(tileOf(page, "Patterns, not flagged"));
  await settle(6);
  assert.deepEqual(srcIps(page), ["10.0.5.4"]);
  page.close();
});

test("Threat IPs: an empty default view says so and offers Show all {n}; with Sources internal the tab says external source IPs are not loaded and never counts them as 0; no run, no baseline", LIMIT_SLOW, async () => {
  // the first day only (one whole UTC day), no flagged session, no intel, internal source IPs only
  const A = await threatHost({ days: 1, over: { anomalies: [], intel: undefined, session_params: { internal_nets: CFG.internal_nets, sources: "internal", idle_gap: 1800, window: 900, min_flows: 5 } } });
  A.run.results = A.run.results.filter((r) => r.entity !== "198.51.100.7").map((r) => ({ ...r, types: [], cluster: null }));
  A.runAggs = new Map([...A.runAggs].filter(([, g]) => g.entity !== "198.51.100.7"));
  const page = await appPage(A, "threats", { ui: threatsUi });
  const text = () => page.root.textContent;
  assert.ok(text().includes(THREATS_EMPTY));
  const showAll = byText(page.root, "button", "Show all 4");
  assert.ok(showAll, "Show all 4");
  // no change line: the rule, with the whole UTC days this run covers (the decision's wording)
  assert.ok(text().includes("Change is shown when the sessions cover 2 or more whole UTC days (first session start to last session end, up to 30 minutes missing at each end); this run covers 1 whole day."));
  assert.ok(!text().includes("second half vs first half"));
  assert.ok(!srcTable(page), "no table in the empty default view");
  // external source IPs not loaded: said, with how to include them, and never a 0 for them; no External option, no scope control
  assert.ok(text().includes(SOURCES_INTERNAL_NOTE));
  assert.ok(SOURCES_INTERNAL_NOTE.includes("set Sources: all, then build the baseline and load the live data again"));
  assert.equal(tileParts(page, "Source IPs").note, "external not loaded");
  assert.ok(!findAll(showSelect(page), (el) => el.localName === "option").some((o) => o.textContent === "External"));
  assert.ok(!byText(page.root, "button", "External"), "no scope control");
  // threat intel off: the tile says "off" and leads to Settings
  assert.equal(tileParts(page, "Threat intel").value, "off");
  assert.equal(tileParts(page, "Threat intel").button, false);
  await click(showAll);
  await settle(6);
  assert.equal(showSelect(page).value, "all");
  assert.deepEqual(srcIps(page), ["10.0.0.1", "10.0.0.3", "10.0.0.2", "10.0.0.8"]);
  assert.equal(statusLine(page), "showing 4 of 4");
  await click(byText(tileOf(page, "Threat intel"), "button", "Settings"));
  assert.equal(page.selected(), "Settings");
  page.close();
  // no run: the words of the other tabs; no baseline either: build one first
  const B = new EngineHost(() => {});
  await B.call("init", { dbName: `threats-ui-${threatDb++}` });
  const p2 = await appPage(B, "threats", { ui: threatsUi });
  assert.ok(p2.root.textContent.includes("Build a baseline first."));
  p2.close();
  const { A: C } = await twoTabs({ analysed: false });
  const p3 = await appPage(C, "threats", { ui: threatsUi });
  assert.ok(p3.root.textContent.includes("No detection run yet: load data and Analyse on Data & baseline."));
  p3.close();
});

test("Threat IPs on a run made before 0.5.0: New vs baseline, Patterns not flagged and the Baseline column are \"–\" with the reason, never 0; a flagged source IP's unflagged sessions are \"not flagged: –\" in its Patterns cell and panel, never \"none\"", LIMIT_SLOW, async () => {
  const A = await threatHost({ over: { patterns: undefined, source_baseline: undefined, source_baseline_params: undefined, intel: undefined, app_version: "0.4.1" } });
  A.run.results = A.run.results.map(({ patterns, approved, ...r }) => r);
  // 10.0.0.8 (flagged, no triage pattern) also had an unflagged session, whose patterns a 0.4.x run did not record (review
  // R4); 10.0.0.1 (flagged, with triage patterns) has one too (S2)
  const g8 = tAgg("10.0.0.8", TD0 + TDAY + 3000, TD0 + TDAY + 3300, [tEdge("10.0.0.40", "3389/tcp", 9, 0, TD0 + TDAY + 3000)]);
  A.runAggs.set(g8.session_id, g8);
  A.run.results.push(tResult(g8, { signals: ["novel_service"] }));
  const page = await appPage(A, "threats", { ui: threatsUi });
  for (const label of ["New vs baseline", "Patterns, not flagged"]) {
    const t = tileParts(page, label);
    assert.deepEqual(t, { value: "–", note: REASON.before_050, button: false, pressed: null }, label);
  }
  assert.equal(tileParts(page, "Threat intel").value, "–");
  assert.equal(tileParts(page, "Threat intel").note, REASON.before_050);
  assert.ok(page.root.textContent.includes(`New vs baseline and patterns not flagged: – (${REASON.before_050}).`));
  await choose(showSelect(page), "all");
  await settle(6);
  const head = findAll(srcTable(page), (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼]/g, "").trim());
  const at = (name) => head.indexOf(name);
  for (const tr of bodyRows(srcTable(page)).filter((x) => x.hasAttribute("data-row-key"))) {
    const cells = cellsOf(tr), ip = tr.getAttribute("data-row-key");
    assert.equal(cells[at("Baseline")].textContent, "–", ip);
    assert.equal(dashTitleIn(cells[at("Baseline")]), REASON.before_050, ip);
    // an unflagged session's patterns were not recorded before 0.5.0: "–", not "none"
    if (["10.0.0.2", "10.0.5.4"].includes(ip)) assert.equal(dashTitleIn(cells[at("Patterns")]), REASON.before_050, ip);
    assert.ok(!/\bnone\b/.test(cells[at("Patterns")].textContent), `${ip}: ${cells[at("Patterns")].textContent}`);
  }
  // the flagged source IPs with an unflagged session: their flagged patterns (if any), then "not flagged: –" with the reason
  const pcell = (ip) => cellsOf(srcRow(page, ip))[at("Patterns")];
  assert.equal(pcell("10.0.0.8").textContent, "not flagged: –");
  assert.equal(dashTitleIn(pcell("10.0.0.8")), REASON.before_050);
  assert.ok(pcell("10.0.0.1").textContent.startsWith("horizontal scanning") && pcell("10.0.0.1").textContent.endsWith("not flagged: –"), pcell("10.0.0.1").textContent);
  assert.equal(dashTitleIn(pcell("10.0.0.1")), REASON.before_050);
  // 10.0.0.6: every session flagged, so its patterns are all known
  assert.ok(!pcell("10.0.0.6").textContent.includes("not flagged"), pcell("10.0.0.6").textContent);
  // the panels say the same
  const patternsLine = async (ip) => {
    await click(srcRow(page, ip));
    await settle(8);
    const dt = find(panelCard(page), (el) => el.localName === "dt" && el.textContent === "Patterns");
    return dt.nextSibling.textContent;
  };
  assert.equal(await patternsLine("10.0.0.8"), `not flagged: – (${REASON.before_050})`);
  const p1 = await patternsLine("10.0.0.1");
  assert.ok(p1.startsWith("horizontal scanning") && p1.endsWith(`not flagged: – (${REASON.before_050})`), p1);
  assert.equal(await patternsLine("10.0.5.4"), `not flagged: – (${REASON.before_050})`);
  assert.ok(!(await patternsLine("10.0.0.6")).includes("not flagged"));
  page.close();
});

test("Threat IPs source table: a header click sorts every row in the worker (ties keep the default order); the search text; chips removed with the keyboard (pattern from Patterns, contacted from the second table)", LIMIT_SLOW, async () => {
  const A = await threatHost();
  const page = await appPage(A, "threats", { ui: threatsUi });
  await choose(showSelect(page), "all");
  await settle(6);
  const header = (name) => findAll(srcTable(page), (el) => el.localName === "th").find((th) => th.textContent.replace(/[▲▼]/g, "").trim() === name);
  // Flows: descending, then ascending; the worker sorts (its answer is shown as given)
  await click(find(header("Flows"), (el) => el.localName === "button"));
  await settle(6);
  assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], ["flows", "desc"]);
  assert.equal(header("Flows").getAttribute("aria-sort"), "descending");
  assert.deepEqual(srcIps(page).slice(0, 2), ["10.0.0.1", "10.0.0.3"]);
  assert.equal(srcIps(page).at(-1), "10.0.0.99", "the contact-only row (no analysed flows) last");
  await press(find(header("Flows"), (el) => el.localName === "button"), "Enter");
  await settle(6);
  assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], ["flows", "asc"]);
  assert.deepEqual(srcIps(page).slice(0, 3), [QSRC, "10.0.5.4", "10.0.0.8"]);
  assert.equal(srcIps(page).at(-1), "10.0.0.99", "the contact-only row last both ways");
  // Source IP: numeric order (IPv4 before text that is no address)
  await click(find(header("Source IP"), (el) => el.localName === "button"));
  await settle(6);
  assert.equal(page.sent("threatSources").sort, "ip");
  assert.deepEqual(srcIps(page), [QSRC, "198.51.100.7", "10.0.5.4", "10.0.0.99", "10.0.0.8", "10.0.0.6", "10.0.0.3", "10.0.0.2", "10.0.0.1"]);
  // the search text: a CIDR, a pattern key, a cluster id, a campaign id
  const search = find(page.root, (el) => el.getAttribute("aria-label") === "Search source IPs");
  for (const [needle, ips] of [["10.0.5.0/24", ["10.0.5.4"]], ["broad_discovery", ["10.0.5.4"]], ["C1", ["10.0.0.8", "10.0.0.1"]], ["R1", ["10.0.0.6"]]]) {
    await searchFor(search, needle);
    assert.deepEqual(srcIps(page), ips, needle);
    assert.equal(page.sent("threatSources").q, needle);
  }
  await searchFor(search, "");
  page.close();
  // Patterns' "Show in Threat IPs": the pattern chip, every source IP with the pattern, flagged or not (the routine one too)
  const p2 = await appPage(A, "patterns", { ui: threatsUi });
  await click(libRow(p2, "management_service_access"));
  await settle(8);
  await click(byText(p2.root, "button", "Show in Threat IPs"));
  await settle(10);
  assert.equal(p2.selected(), "Threat IPs");
  const chip = () => find(p2.root, (el) => hasClass(el, "fp-chip"));
  assert.equal(chip().firstChild.textContent, "pattern new management-service access");
  assert.equal(showSelect(p2).value, "all");
  assert.deepEqual(srcIps(p2), ["10.0.0.1", "10.0.0.3"]);
  const remove = find(chip(), (el) => el.localName === "button");
  assert.equal(accessibleName(remove), "Remove the filter pattern new management-service access");
  assert.ok(tabOrder(p2.root).includes(remove));
  await press(remove, "Enter");
  await settle(6);
  noNode(chip(), "the chip is gone");
  assert.equal(srcIps(p2).length, 9);
  // the library's Top source IPs: a button opens the source IP's panel in Threat IPs
  await p2.open("Patterns");
  await settle(6);
  const top = find(cellsOf(libRow(p2, "management_service_access"))[6], (el) => el.localName === "button" && el.textContent === "10.0.0.3");
  // (its sessions with the pattern: one; "1 sessions" is patterns.jsx's wording, WP3a's file)
  assert.equal(top.getAttribute("title"), "10.0.0.3: 0 flagged of 1 sessions - open in Threat IPs");
  await click(top);
  await settle(10);
  assert.equal(p2.selected(), "Threat IPs");
  assert.equal(find(panelCard(p2), (el) => el.localName === "h2").textContent, "10.0.0.3");
  // the second table: a row's strip, "Show its source IPs": the "contacted" chip
  const addr = tableIn(p2.root, "Listed and rare addresses");
  await click(bodyRows(addr).find((tr) => tr.getAttribute("data-row-key") === "203.0.113.5"));
  await settle(8);
  await click(byText(p2.root, "button", "Show its source IPs"));
  await settle(8);
  assert.equal(chip().firstChild.textContent, "contacted 203.0.113.5");
  assert.deepEqual(srcIps(p2), ["10.0.0.1"]);
  assert.deepEqual(p2.sent("threatSources").chips, [{ kind: "contacted", address: "203.0.113.5" }]);
  await press(find(chip(), (el) => el.localName === "button"), " ");
  await settle(6);
  noNode(chip(), "the contacted chip is gone");
  p2.close();
});

test("Threat IPs paging: rows come in pages of 500 (Show 500 more), \"showing 500 of N\"; Export CSV writes every row of the filter and order", LIMIT_SLOW, async () => {
  const A = await threatHost({ extra: 1010 });
  const page = await appPage(A, "threats", { ui: threatsUi });
  await choose(showSelect(page), "all");
  await settle(8);
  const n = 1019;
  assert.equal(srcIps(page).length, 500);
  assert.equal(statusLine(page), `showing 500 of ${fmtNumber(n)}`);
  assert.deepEqual([page.sent("threatSources").offset, page.sent("threatSources").limit], [0, 500]);
  const moreButton = () => findAll(page.root, (el) => el.localName === "button" && /^Show [\d,]+ more$/.test(el.textContent))[0];
  assert.equal(moreButton()?.textContent, "Show 500 more");
  await click(moreButton());
  await settle(8);
  assert.deepEqual([page.sent("threatSources").offset, page.sent("threatSources").limit], [500, 500]);
  assert.equal(srcIps(page).length, 1000);
  assert.equal(statusLine(page), `showing 1,000 of ${fmtNumber(n)}`);
  assert.equal(moreButton()?.textContent, "Show 19 more");
  await click(moreButton());
  await settle(8);
  assert.equal(srcIps(page).length, n);
  assert.equal(new Set(srcIps(page)).size, n, "each row once");
  noNode(moreButton(), "no more rows: no button");
  // the order is the worker's default all through the pages: flagged first, the address last
  assert.deepEqual(srcIps(page).slice(0, 3), ["10.0.0.6", "10.0.0.1", "10.0.0.8"]);
  // a new filter starts again at the first page
  await searchFor(find(page.root, (el) => el.getAttribute("aria-label") === "Search source IPs"), "10.1.");
  assert.equal(srcIps(page).length, 500);
  assert.equal(statusLine(page), "showing 500 of 1,010");
  // Export CSV: every row of the filter, not only those shown
  let saved = null;
  const create = globalThis.URL.createObjectURL;
  globalThis.URL.createObjectURL = (blob) => { saved = blob; return "blob:test"; };
  try {
    await click(byText(page.root, "button", "Export CSV"));
    await settle(6);
  } finally { globalThis.URL.createObjectURL = create; }
  assert.deepEqual(page.sent("threatExport"), { what: "sources", show: "all", q: "10.1.", chips: [], sort: "default", dir: "desc", scope: null });
  const lines = (await saved.text()).split("\n");
  assert.equal(lines.length, 1 + 1010);
  page.close();
});
const fmtNumber = (n) => n.toLocaleString();

test("Threat IPs panel: a row (click or Enter) opens it with its buttons; a contact-only row has no graph or Destinations button; Escape gives the focus back to the row; its sessions open in Anomalies", LIMIT_SLOW, async () => {
  const A = await threatHost();
  const page = await appPage(A, "threats", { ui: threatsUi });
  const row = srcRow(page, "10.0.0.1");
  await press(row, "Enter");
  await settle(8);
  sameNode(page.document.activeElement, row, "the row keeps the focus");
  const card = panelCard(page);
  const h2 = find(card, (el) => el.localName === "h2");
  assert.equal(h2.textContent, "10.0.0.1");
  assert.equal(h2.getAttribute("tabIndex") ?? h2.getAttribute("tabindex"), "-1");
  for (const b of ["Show in network graph", "Its destinations"]) assert.ok(byText(card, "button", b), b);
  for (const a of ["Events in Search", "Events in Search, last 7 days"]) assert.ok(linkIn(card, a), a);
  const text = card.textContent;
  for (const part of ["suspected", "score 5", "1 anomaly of 2 sessions", "C1: 10.0.0.1, 10.0.0.8", "returning; 5 sessions in the baseline",
    "New permitted services after a block: 3389/tcp (6 flows, 1 session, each in the same session)", "Likely scripted 1",
    "AI involvement: unknown; no corroborating evidence.", "not flagged: new management-service access"]) assert.ok(text.includes(part), part);
  // its sessions, flagged and not; a row opens the session in Anomalies
  const sessions = tableIn(card, "Sessions of 10.0.0.1");
  assert.equal(bodyRows(sessions).length, 2);
  // Escape in the panel: closed, the focus back on the row
  await press(byText(card, "button", "Its destinations"), "Escape");
  await settle(4);
  noNode(panelCard(page), "the panel is closed");
  sameNode(page.document.activeElement, srcRow(page, "10.0.0.1"), "the focus is back on the row");
  // a click opens a row too; the contact-only row: no graph or Destinations button, its words
  await click(srcRow(page, "10.0.0.99"));
  await settle(8);
  const c2 = panelCard(page);
  assert.equal(find(c2, (el) => el.localName === "h2").textContent, "10.0.0.99");
  for (const b of ["Show in network graph", "Its destinations"]) noNode(byText(c2, "button", b), `no ${b} for a contact-only row`);
  // no search of the source's sessions (it has none): the only search link is its listed contact's (both addresses)
  const head2 = find(c2, (el) => hasClass(el, "fp-card-head"));
  noNode(linkIn(head2, "Events in Search"), "no raw-events search of sessions without an analysed session");
  noNode(linkIn(c2, "Events in Search, last 7 days"), "no 7-day search without an analysed session");
  const hitLinks = findAll(c2, (el) => el.localName === "a" && el.textContent === "Events in Search");
  assert.equal(hitLinks.length, 1);
  assert.equal(hitLinks[0].getAttribute("title"), "Raw events between 10.0.0.99 and 203.0.113.200");
  assert.ok(c2.textContent.includes(contactOnlyText(5)));
  assert.equal(cellsOf(srcRow(page, "10.0.0.99"))[0].textContent, "no analysed session");
  assert.ok(cellsOf(srcRow(page, "10.0.0.99")).some((td) => td.textContent === "0 analysed"));
  // Patterns and Flagged: words ("none", titled "no analysed session"), not "–", which is for what was not looked up or is
  // not available (spec 2.1; review R10)
  const heads99 = findAll(srcTable(page), (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼?]/g, "").trim());
  for (const col of ["Patterns", "Flagged"]) {
    const cell = cellsOf(srcRow(page, "10.0.0.99"))[heads99.indexOf(col)];
    assert.equal(cell.textContent, "none", col);
    assert.equal(find(cell, (el) => el.hasAttribute?.("title"))?.getAttribute("title"), "no analysed session", col);
  }
  // the buttons: the network graph with the source IP, Destinations with its pairs (src:), Anomalies with a session
  await click(srcRow(page, "10.0.0.1"));
  await settle(8);
  await click(byText(panelCard(page), "button", "Its destinations"));
  await pause();
  assert.equal(page.selected(), "Destinations");
  assert.deepEqual([page.sent("destinations").kind, page.sent("destinations").q], ["pair", "src:10.0.0.1"]);
  assert.equal(find(page.root, (el) => el.getAttribute("aria-label") === "Filter").value, "src:10.0.0.1");
  assert.equal(byText(page.root, "button", "Source → destination pairs").getAttribute("aria-pressed"), "true");
  // read once: Destinations opened again keeps what the user has since typed
  await type(find(page.root, (el) => el.getAttribute("aria-label") === "Filter"), "10.0.0.9");
  await page.open("Threat IPs");
  await page.open("Destinations");
  await pause();
  assert.equal(find(page.root, (el) => el.getAttribute("aria-label") === "Filter").value, "", "the view's own start, not the old filter again");
  await page.open("Threat IPs");
  await click(srcRow(page, "10.0.0.1"));
  await settle(8);
  await click(byText(panelCard(page), "button", "Show in network graph"));
  await settle(6);
  assert.equal(page.selected(), "Network graph");
  assert.equal(globalThis.fpPageCtx.focus.graphEntity, "10.0.0.1");
  await page.open("Threat IPs");
  await click(srcRow(page, "10.0.0.1"));
  await settle(8);
  await click(bodyRows(tableIn(panelCard(page), "Sessions of 10.0.0.1"))[1]);
  await settle(8);
  assert.ok(page.selected().startsWith("Anomalies"));
  page.close();
});

test("Threat IPs Events in Search: the SPL quotes every address with q() (a source IP and a peer holding a quote and a pipe) and the link is URL-encoded", LIMIT_SLOW, async () => {
  const A = await threatHost();
  const env = splunkWebEnv();
  const page = await appPage(A, "threats", { ui: threatsUi, env });
  const params = (a) => new URL(a.getAttribute("href"), "http://127.0.0.1:8000").searchParams;
  const encoded = (a) => {
    const href = a.getAttribute("href");
    assert.ok(href.startsWith("/en-US/app/fortiprint/search?q="), href);
    // nothing of the SPL as typed: quotes, pipes and spaces are encoded
    assert.ok(!/["| ]/.test(href), href);
  };
  // the source holding a quote and a pipe: its panel's two links
  await choose(showSelect(page), "all");
  await settle(6);
  await click(srcRow(page, QSRC));
  await settle(8);
  const card = panelCard(page);
  const drill = A.drillSource("live");
  const want = buildRawEventsSpl(A.cfg, QSRC, drill);
  assert.ok(want.includes('srcip="10.0.0.66\\"|outputlookup x"'), want);
  const win = linkIn(card, "Events in Search"), week = linkIn(card, "Events in Search, last 7 days");
  encoded(win); encoded(week);
  assert.equal(params(win).get("q"), want);
  assert.deepEqual([params(win).get("earliest"), params(win).get("latest")], [String(TD0 + TDAY + 200 - 60), String(TD0 + TDAY + 300 + 60)]);
  assert.equal(params(week).get("q"), want);
  assert.deepEqual([params(week).get("earliest"), params(week).get("latest")], ["-7d@d", "now"]);
  // the peer holding a quote and a pipe: its row's strip, the hit's link (both addresses quoted, either way)
  const addr = tableIn(page.root, "Listed and rare addresses");
  await click(bodyRows(addr).find((tr) => tr.getAttribute("data-row-key") === QPEER));
  await settle(8);
  const strip = find(page.root, (el) => el.getAttribute("role") === "region" && el.getAttribute("aria-label") === `Hits of ${QPEER}`);
  const hit = linkIn(strip, "Events in Search");
  encoded(hit);
  const pair = buildPairEventsSpl(A.cfg, "10.0.0.1", QPEER, drill);
  assert.ok(pair.includes('dstip="203.0.113.9\\" | delete"') && pair.includes('srcip="10.0.0.1"'), pair);
  assert.equal(params(hit).get("q"), pair);
  assert.deepEqual([params(hit).get("earliest"), params(hit).get("latest")], [String(TD0 + 1300 - 60), String(TD0 + 1360 + 60)]);
  // outside Splunk Web: no search link
  page.close();
  const p2 = await appPage(A, "threats", { ui: threatsUi, env: { ...env, inSplunk: false } });
  await click(srcRow(p2, "10.0.0.1"));
  await settle(8);
  noNode(linkIn(panelCard(p2), "Events in Search"), "no link outside Splunk Web");
  p2.close();
});

test("Threat IPs second table: the listed, rare, beacon and upload rows with their badges; a row's strip with its hits, Source IP in this tab and Pairs in Destinations", LIMIT_SLOW, async () => {
  const A = await threatHost();
  const page = await appPage(A, "threats", { ui: threatsUi });
  const addr = () => tableIn(page.root, "Listed and rare addresses");
  const card = page.card("Listed and rare addresses");
  assert.ok(card.textContent.includes(ADDRESSES_SUB));
  const rowOf = (a) => bodyRows(addr()).find((tr) => tr.getAttribute("data-row-key") === a);
  const badges = (a) => findAll(cellsOf(rowOf(a))[1], (el) => hasClass(el, "fp-tag")).map((el) => el.textContent);
  assert.deepEqual(badges("203.0.113.200"), ["listed"]);
  assert.deepEqual(badges("203.0.113.5"), ["rare external peer"]);
  assert.deepEqual(badges("198.51.100.50"), ["beacon"]);
  assert.deepEqual(badges("192.0.2.77"), ["upload"]);
  assert.deepEqual(badges(QPEER), ["upload"]);
  // the usable listed address first; the others by flagged sources, sent, flows
  assert.equal(bodyRows(addr())[0].getAttribute("data-row-key"), "203.0.113.200");
  const cells = cellsOf(rowOf("192.0.2.77")).map((td) => td.textContent);
  assert.deepEqual([cells[2], cells[3], cells[4], cells[5]], ["out", "1 (1)", "5", "0"]);
  assert.equal(cells[9], "analysed sessions");
  assert.equal(cellsOf(rowOf("203.0.113.200"))[9].textContent, "whole load");
  // a row's strip: its hits; Source IP in this tab opens the peer's panel; Pairs in Destinations (analysed sessions only)
  await click(rowOf("192.0.2.77"));
  await settle(8);
  const strip = () => find(page.root, (el) => el.getAttribute("role") === "region" && (el.getAttribute("aria-label") || "").startsWith("Hits of"));
  assert.equal(strip().getAttribute("aria-label"), "Hits of 192.0.2.77");
  assert.equal(bodyRows(tableIn(strip(), "Hits of 192.0.2.77")).length, 1);
  assert.equal(page.sent("threatAddress").scope, null, "the strip asks for the scope shown (the worker's default)");
  await click(byText(strip(), "button", "Source IP in this tab"));
  await settle(10);
  assert.equal(find(panelCard(page), (el) => el.localName === "h2").textContent, "10.0.0.8");
  // its row is the table's one row (chip "source IP"), whatever the Show option and page
  assert.deepEqual(srcIps(page), ["10.0.0.8"]);
  assert.equal(find(page.root, (el) => hasClass(el, "fp-chip"))?.firstChild.textContent, "source IP 10.0.0.8");
  await click(byText(strip(), "button", "Pairs in Destinations"));
  await pause();
  assert.equal(page.selected(), "Destinations");
  assert.deepEqual([page.sent("destinations").kind, page.sent("destinations").q], ["pair", "dst:192.0.2.77"]);
  // a listed address found over the whole load only: no Pairs in Destinations; its contact-only peer opens its panel
  await page.open("Threat IPs");
  await click(rowOf("203.0.113.200"));
  await settle(8);
  noNode(byText(strip(), "button", "Pairs in Destinations"), "no pairs for a hit outside the analysed sessions");
  await click(byText(strip(), "button", "Source IP in this tab"));
  await settle(10);
  assert.equal(find(panelCard(page), (el) => el.localName === "h2").textContent, "10.0.0.99");
  // Close
  await click(byText(strip(), "button", "Close"));
  noNode(strip(), "the strip is closed");
  // the strip follows the scope, as its row's count does (review R8)
  await click(find(page.root, (el) => el.localName === "button" && el.textContent === "Internal" && el.parentNode?.getAttribute("role") === "group"));
  await settle(10);
  await click(rowOf("192.0.2.77"));
  await settle(8);
  assert.equal(page.sent("threatAddress").scope, "internal");
  assert.equal(bodyRows(tableIn(strip(), "Hits of 192.0.2.77")).length, 1);
  page.close();
});

test("Threat IPs second table: Show more adds its page only to the rows it continues; a page asked for before a scope change is dropped, not added to the new scope's rows", LIMIT_SLOW, async () => {
  const A = await threatHost();
  // the worker answers the first page with 600 more rows than it holds, so Show more is offered; the next page waits
  const orig = A.rpc_threatAddresses.bind(A);
  let release = null;
  const late = { address: "192.0.2.250", reasons: ["upload"], usable: false, direction: "out", sources: 1, flagged_sources: 1, flows: 5, blocked: 0, sent: 10,
    rcvd: 0, top_services: [], first: TD0 + 100, last: TD0 + 200, window: "analysed" };
  A.rpc_threatAddresses = async (args) => {
    const d = await orig(args);
    if (!args.offset) return { ...d, total: d.total + 600 };
    await new Promise((res) => { release = res; });
    return { ...d, rows: [late], total: d.total + 600 };
  };
  const page = await appPage(A, "threats", { ui: threatsUi });
  const keys = () => bodyRows(tableIn(page.root, "Listed and rare addresses")).map((tr) => tr.getAttribute("data-row-key"));
  const card = page.card("Listed and rare addresses");
  const moreButton = byText(card, "button", "Show 500 more");
  assert.ok(moreButton, "Show 500 more");
  await click(moreButton);
  await settle(4);
  assert.deepEqual([page.sent("threatAddresses").offset, page.sent("threatAddresses").scope], [5, null], "the next page of the rows shown, their scope");
  assert.ok(release, "the next page is on its way");
  // the scope changes meanwhile: the rows of the new scope come
  await click(find(page.root, (el) => el.localName === "button" && el.textContent === "Internal" && el.parentNode?.getAttribute("role") === "group"));
  await settle(10);
  assert.equal(page.sent("threatAddresses").scope, "internal");
  const now = keys();
  assert.ok(now.length > 0 && !now.includes("192.0.2.250"));
  // the old scope's page arrives: dropped
  release();
  await settle(10);
  assert.deepEqual(keys(), now, "the late page is not added to the new scope's rows");
  // a page asked for the rows shown is added to them
  await click(byText(page.card("Listed and rare addresses"), "button", "Show 500 more"));
  await settle(4);
  assert.equal(page.sent("threatAddresses").scope, "internal");
  release();
  await settle(10);
  assert.deepEqual(keys(), [...now, "192.0.2.250"]);
  page.close();
});

test("Threat IPs scope (user answer 4): Internal / External / All, All by default for a run with external source IPs; the tiles, the tables and the External columns follow it, sorted in the worker", LIMIT_SLOW, async () => {
  const A = await threatHost();
  const page = await appPage(A, "threats", { ui: threatsUi });
  const seg = (label) => find(page.root, (el) => el.localName === "button" && el.textContent === label && el.parentNode?.getAttribute("role") === "group"
    && el.parentNode.parentNode?.getAttribute("aria-label") === "Source IPs counted");
  assert.equal(seg("All").getAttribute("aria-pressed"), "true");
  assert.equal(page.sent("threatSummary").scope, null, "the worker's default");
  await click(seg("External"));
  await settle(10);
  assert.equal(seg("External").getAttribute("aria-pressed"), "true");
  assert.equal(page.sent("threatSummary").scope, "external");
  assert.equal(page.sent("threatSources").scope, "external");
  assert.equal(page.sent("threatAddresses").scope, "external");
  assert.equal(tileParts(page, "Source IPs").value, "2");
  assert.equal(tileParts(page, "New vs baseline").note, "returning 0 · thin history 0 · new in a known /24 0 · 2 outside the baseline's scope (not counted)");
  await choose(showSelect(page), "all");
  await settle(6);
  assert.deepEqual(srcIps(page), ["198.51.100.7", QSRC]);
  const head = findAll(srcTable(page), (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼?]/g, "").trim());
  // (no Intel column in External, WP8: a listed contact shows in the Source IP cell; this row has none)
  assert.deepEqual(head, ["Level", "Score", "Source IP", "Patterns", "Flagged", "Permitted / blocked", "After a block", "Internal targets", "Services", "Seen (UTC)", "Baseline"]);
  const cells = cellsOf(srcRow(page, "198.51.100.7")).map((td) => td.textContent);
  assert.deepEqual(cells.slice(5, 9), ["7 / 3", "0", "2", "2"]);
  assert.equal(cells[10], "outside the baseline's scope");
  assert.ok(cells[2].includes("external"));
  assert.ok(!find(cellsOf(srcRow(page, "198.51.100.7"))[2], (el) => el.hasAttribute?.("data-intel-in-ip")));
  // Seen: first and last date-time, each one unbreakable line (WP3c-R1: beside the panel the table is drawn at its
  // narrowest, and a date-time broken at every space made each row five lines tall; npm run check:layout measures it)
  const seenParts = findAll(cellsOf(srcRow(page, "198.51.100.7"))[9], (el) => el.localName === "span" && hasClass(el, "fp-block"));
  assert.deepEqual(seenParts.map((el) => [hasClass(el, "fp-nw"), /^(to )?\d{4}-\d\d-\d\d \d\d:\d\d:\d\dZ$/.test(el.textContent)]), [[true, true], [true, true]]);
  assert.ok(seenParts[1].textContent.startsWith("to "));
  // the inbound columns are sorted by the worker too, each in the order of its figures (desc, then asc; a tie keeps the
  // default order: 198.51.100.7 first, 10 analysed flows to QSRC's 6). 198.51.100.7: 7 permitted, 0 after a block, 2
  // internal targets, 2 services, first seen on the first day; QSRC: 6, 0, 1, 1, the second day
  const thOf = (start) => findAll(srcTable(page), (el) => el.localName === "th").find((th) => th.textContent.startsWith(start));
  const sortBy = async (start) => { await click(find(thOf(start), (el) => el.localName === "button")); await settle(6); };
  const want = { "Permitted / blocked": ["permitted", ["198.51.100.7", QSRC], [QSRC, "198.51.100.7"]],
    "After a block": ["after_block", ["198.51.100.7", QSRC], ["198.51.100.7", QSRC]],
    "Internal targets": ["targets", ["198.51.100.7", QSRC], [QSRC, "198.51.100.7"]],
    "Services": ["services", ["198.51.100.7", QSRC], [QSRC, "198.51.100.7"]],
    "Seen (UTC)": ["seen", [QSRC, "198.51.100.7"], ["198.51.100.7", QSRC]] };
  for (const [head, [key, desc, asc]] of Object.entries(want)) {
    await sortBy(head);
    assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], [key, "desc"], head);
    assert.equal(thOf(head).getAttribute("aria-sort"), "descending", head);
    assert.deepEqual(srcIps(page), desc, `${head} desc`);
    await sortBy(head);
    assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], [key, "asc"], head);
    assert.deepEqual(srcIps(page), asc, `${head} asc`);
  }
  await sortBy("Internal targets");
  assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], ["targets", "desc"]);
  // Internal: without the external source IPs; the sort by an External column is dropped (its column is not shown): the
  // worker gets the default order, the table and its export are in it, and no header claims a sort (review R1)
  await click(seg("Internal"));
  await settle(10);
  assert.equal(tileParts(page, "Source IPs").value, "6");
  assert.deepEqual(srcIps(page).filter((ip) => ip === QSRC || ip.startsWith("198.")), []);
  assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], ["default", "desc"]);
  const heads = () => findAll(srcTable(page), (el) => el.localName === "th");
  assert.deepEqual(heads().filter((th) => th.getAttribute("aria-sort") !== "none").map((th) => th.textContent), [], "no header claims a sort");
  assert.deepEqual(heads().filter((th) => /[▲▼]/.test(th.textContent)).map((th) => th.textContent), [], "no sort arrow");
  // (the default order: the flagged by level, the contact-only 10.0.0.99 by its intel rank, 10.0.5.4 by its leading
  // not-flagged pattern, then by flows)
  assert.deepEqual(srcIps(page), ["10.0.0.6", "10.0.0.1", "10.0.0.8", "10.0.0.99", "10.0.5.4", "10.0.0.3", "10.0.0.2"], "the default order");
  let saved = null;
  const create = globalThis.URL.createObjectURL;
  globalThis.URL.createObjectURL = (blob) => { saved = blob; return "blob:test"; };
  try { await click(byText(page.root, "button", "Export CSV")); await settle(6); } finally { globalThis.URL.createObjectURL = create; }
  assert.deepEqual([page.sent("threatExport").sort, page.sent("threatExport").dir, page.sent("threatExport").scope], ["default", "desc", "internal"]);
  assert.ok(saved, "the CSV was written");
  // back to External: the dropped sort does not come back
  await click(seg("External"));
  await settle(10);
  assert.equal(page.sent("threatSources").sort, "default");
  assert.deepEqual(heads().filter((th) => th.getAttribute("aria-sort") !== "none").map((th) => th.textContent), []);
  // a sort by a column every scope shows (Flows in All and Internal) is kept across the scope change
  await click(seg("All"));
  await settle(10);
  await sortBy("Flows");
  await click(seg("Internal"));
  await settle(10);
  assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], ["flows", "desc"]);
  assert.equal(thOf("Flows").getAttribute("aria-sort"), "descending");
  // and dropped under External, which has no Flows column
  await click(seg("External"));
  await settle(10);
  assert.equal(page.sent("threatSources").sort, "default");
  // Show External (the external source IPs) is offered only in the scope All: under Internal it would be empty, under
  // External every row (review R7); picked in All, a scope change makes it All
  const options = () => findAll(showSelect(page), (el) => el.localName === "option").map((o) => o.value);
  assert.ok(!options().includes("external"), "no External option under External");
  await click(seg("Internal"));
  await settle(10);
  assert.ok(!options().includes("external"), "no External option under Internal");
  await click(seg("All"));
  await settle(10);
  assert.ok(options().includes("external"), "External in the scope All");
  await choose(showSelect(page), "external");
  await settle(6);
  assert.deepEqual(srcIps(page), ["198.51.100.7", QSRC]);
  await click(seg("External"));
  await settle(10);
  assert.equal(showSelect(page).value, "all", "under External: All (the same rows), not an option the select no longer has");
  assert.deepEqual(srcIps(page), ["198.51.100.7", QSRC]);
  await click(seg("All"));
  await settle(10);
  await choose(showSelect(page), "external");
  await settle(6);
  await click(seg("Internal"));
  await settle(10);
  assert.equal(showSelect(page).value, "all");
  assert.equal(page.sent("threatSources").show, "all");
  assert.ok(srcIps(page).length > 0, "rows, not an empty table");
  // a new run while the tab is open (here the page's refresh, as after Analyse): the worker's default scope again (All), so
  // a sort by an External column is dropped, with its arrow; a sort by a column the default scope shows is kept
  await page.open("Network graph");
  const ctx = globalThis.fpPageCtx;
  await page.open("Threat IPs");
  await pause();
  await click(seg("External"));
  await pause();
  await choose(showSelect(page), "all");
  await pause();
  await sortBy("Internal targets");
  assert.equal(page.sent("threatSources").sort, "targets");
  A.run.at += 1;
  await ctx.refresh();
  await pause();
  assert.equal(seg("All").getAttribute("aria-pressed"), "true");
  assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir, page.sent("threatSources").scope], ["default", "desc", null]);
  assert.ok(findAll(srcTable(page), (el) => el.localName === "th").every((th) => (th.getAttribute("aria-sort") ?? "none") === "none"));
  await sortBy("Flows");
  A.run.at += 1;
  await ctx.refresh();
  await pause();
  assert.deepEqual([page.sent("threatSources").sort, page.sent("threatSources").dir], ["flows", "desc"]);
  assert.equal(thOf("Flows").getAttribute("aria-sort"), "descending");
  page.close();
});

test("Overview: a bar of Source IPs to look at opens the source IP in Threat IPs, its panel open", LIMIT_SLOW, async () => {
  const { A } = await twoTabs();
  const page = await appPage(A, "overview", { ui: threatsUi });
  const card = page.card("Source IPs to look at");
  assert.ok(card.textContent.includes("Click a bar to open the source IP in Threat IPs."));
  const chart = globalThis.fpCharts.findLast((c) => c.label === "Source IPs ranked");
  chart.onClick({ name: "10.30.0.2" });
  await settle(10);
  assert.equal(page.selected(), "Threat IPs");
  assert.equal(find(panelCard(page), (el) => el.localName === "h2").textContent, "10.30.0.2");
  // the heatmap still opens the network graph (its click is unchanged)
  page.close();
});

test("Threat IPs: a source IP opened from another view is the table's one row (chip \"source IP\", Show All), wherever it is in the whole list (beyond the first 500 rows too); Escape gives the focus back to its row; answers of an older run are dropped", LIMIT_SLOW, async () => {
  // 1,019 rows: 10.1.4.9 is at position 1,018 of Show All, far beyond the first page of 500 (review R2)
  const A = await threatHost({ extra: 1010 });
  // the external source 198.51.100.7 is listed, and reached the internal source 10.0.0.8 (an inbound hit)
  A.run.intel.listed["198.51.100.7"] = [0];
  A.run.intel.hits.push({ addr: "198.51.100.7", peer: "10.0.0.8", dir: "in", usable: true, outcome: "permitted", flows: 1, blocked: 0, sent: 10, rcvd: 0,
    first: TD0 + 600, last: TD0 + 600, window: "analysed", service: "22/tcp" });
  const all = (await A.call("threatSources", { show: "all", offset: 0, limit: 5000 })).rows.map((r) => r.ip);
  assert.ok(all.indexOf("10.1.4.9") >= 500, `10.1.4.9 at ${all.indexOf("10.1.4.9")}`);
  const page = await appPage(A, "threats", { ui: threatsUi });
  const search = () => find(page.root, (el) => el.getAttribute("aria-label") === "Search source IPs");
  const chips = () => findAll(page.root, (el) => hasClass(el, "fp-chip")).map((el) => el.firstChild.textContent);
  // a search text typed before: the request replaces it (it could hide the row)
  await searchFor(search(), "10.1.0.");
  // the page's showSource (as the session panel's "Source IP in Threat IPs" calls it), from the network graph (a
  // placeholder here, which hands the test the page's context): an unflagged source the default view does not show
  await page.open("Network graph");
  globalThis.fpPageCtx.showSource("10.1.4.9");
  await settle(14);
  assert.equal(page.selected(), "Threat IPs");
  assert.equal(find(panelCard(page), (el) => el.localName === "h2").textContent, "10.1.4.9");
  assert.equal(showSelect(page).value, "all");
  assert.deepEqual(chips(), ["source IP 10.1.4.9"]);
  assert.equal(search().value, "");
  assert.deepEqual(page.sent("threatSources").chips, [{ kind: "source", ip: "10.1.4.9" }]);
  assert.deepEqual(srcIps(page), ["10.1.4.9"]);
  assert.equal(statusLine(page), "showing 1 of 1");
  assert.equal(srcRow(page, "10.1.4.9").getAttribute("aria-selected"), "true");
  // Escape in the panel: closed, the focus on its row (not on the table)
  await press(byText(panelCard(page), "button", "Its destinations"), "Escape");
  await settle(4);
  noNode(panelCard(page), "the panel is closed");
  sameNode(page.document.activeElement, srcRow(page, "10.1.4.9"), "the focus is back on the row");
  // the chip is removed with the keyboard: every row again (in pages)
  const remove = find(find(page.root, (el) => hasClass(el, "fp-chip")), (el) => el.localName === "button");
  assert.equal(accessibleName(remove), "Remove the filter source IP 10.1.4.9");
  await press(remove, "Enter");
  await settle(8);
  assert.deepEqual(chips(), []);
  assert.equal(statusLine(page), "showing 500 of 1,019");
  // another chip (here "contacted", from the second table) replaces the source IP chip, which keeps one row only
  await page.open("Network graph");
  globalThis.fpPageCtx.showSource("10.0.0.1");
  await settle(14);
  assert.deepEqual(chips(), ["source IP 10.0.0.1"]);
  await click(bodyRows(tableIn(page.root, "Listed and rare addresses")).find((tr) => tr.getAttribute("data-row-key") === "203.0.113.5"));
  await settle(8);
  await click(byText(page.root, "button", "Show its source IPs"));
  await settle(8);
  assert.deepEqual(chips(), ["contacted 203.0.113.5"]);
  // a source outside the scope chosen: every source IP again (the worker's default, All), so its row is shown. Under External,
  // the listed external source 198.51.100.7's inbound hit (kept in every scope) names the internal source 10.0.0.8 it reached
  const seg = (label) => find(page.root, (el) => el.localName === "button" && el.textContent === label && el.parentNode?.getAttribute("role") === "group"
    && el.parentNode.parentNode?.getAttribute("aria-label") === "Source IPs counted");
  await click(seg("External"));
  await settle(10);
  await click(bodyRows(tableIn(page.root, "Listed and rare addresses")).find((tr) => tr.getAttribute("data-row-key") === "198.51.100.7"));
  await settle(8);
  const strip = find(page.root, (el) => el.getAttribute("role") === "region" && el.getAttribute("aria-label") === "Hits of 198.51.100.7");
  await click(byText(strip, "button", "Source IP in this tab"));
  await settle(16);
  assert.equal(find(panelCard(page), (el) => el.localName === "h2").textContent, "10.0.0.8");
  assert.equal(seg("All").getAttribute("aria-pressed"), "true");
  assert.deepEqual(srcIps(page), ["10.0.0.8"]);
  // an answer of another run (another tab's detection meanwhile) is not shown
  const orig = A.rpc_threatSummary.bind(A);
  A.rpc_threatSummary = async (args) => ({ ...(await orig(args)), at: 1 });
  await page.open("Network graph");
  await page.open("Threat IPs");
  assert.ok(page.root.textContent.includes("Loading…"));
  noNode(tileOf(page, "Source IPs"), "no tiles of another run");
  page.close();
});

test("page: a toast already pushed out by newer ones does not render the page again when its time ends", LIMIT, async () => {
  const { A } = await twoTabs({ analysed: false });
  const page = await appPage(A, "overview");
  let renders = 0, ctx = globalThis.fpPageCtx;
  // the placeholder view hands the page's context to the test at each render of the page (test/_dom.mjs viewStubs)
  Object.defineProperty(globalThis, "fpPageCtx", { configurable: true, get: () => ctx, set: (v) => { renders++; ctx = v; } });
  try {
    await settle(4);
    ctx.toast("first", "info", 40);
    ctx.toast("second", "info", 1500);
    ctx.toast("third", "info", 1500);
    await settle(4);
    assert.deepEqual(page.toasts(), ["second", "third"], "two toasts at most: the first one is gone");
    const before = renders;
    await new Promise((res) => setTimeout(res, 80)); // the first toast's time ends
    await settle(4);
    assert.equal(renders, before, "no render for a toast no longer shown");
    assert.deepEqual(page.toasts(), ["second", "third"]);
    await new Promise((res) => setTimeout(res, 1600));
    await settle(4);
    assert.deepEqual(page.toasts(), []);
    assert.ok(renders > before, "a toast shown that ends renders the page");
  } finally {
    delete globalThis.fpPageCtx;
    globalThis.fpPageCtx = ctx;
  }
  page.close();
});

// ---------------------------------------------------------------- threat intel on the page (WP8)
// A raw-log run with contacts: 12 source IPs (10.30.0.1-12) with a 4-day baseline (sessions file) and a live day of logs at
// 09:00; 10.30.0.5 contacts 185.220.101.47 in a session of its own (flagged), 10.30.0.99 contacts 203.0.113.77 twice and has
// no analysed session (contact-only). The typed list holds both, 185.220.101.47 with weight 80.
const INTEL_DAY = Date.UTC(2026, 11, 10) / 1000;
const INTEL_TYPED = "45.77.12.9, feed-a\n185.220.101.47, feed-b, 80\n203.0.113.77, feed-c";
const fgLine = (t, src, dst, port) => {
  const d = new Date(t * 1000).toISOString();
  return `date=${d.slice(0, 10)} time=${d.slice(11, 19)} eventtime=${t}000000000 tz="+0000" logid="0000000013" type="traffic" subtype="forward" `
    + `srcip=${src} srcport=51000 dstip=${dst} dstport=${port} proto=6 action="close" duration=2 sentbyte=1200 rcvdbyte=5400\n`;
};
function intelLog(extra = []) {
  const lines = [...extra];
  for (let s = 1; s <= 12; s++) {
    for (let i = 0; i < 6; i++) {
      lines.push(fgLine(INTEL_DAY + 9 * 3600 + s * 60 + i * 40, `10.30.0.${s}`, `10.40.${s}.1`, 445));
      lines.push(fgLine(INTEL_DAY + 9 * 3600 + s * 60 + i * 40 + 5, `10.30.0.${s}`, "52.96.1.10", 443));
    }
  }
  for (let i = 0; i < 6; i++) lines.push(fgLine(INTEL_DAY + 14 * 3600 + i * 30, "10.30.0.5", "185.220.101.47", 443));
  for (let i = 0; i < 2; i++) lines.push(fgLine(INTEL_DAY + 15 * 3600 + i * 30, "10.30.0.99", "203.0.113.77", 443));
  return textFile("live.log", lines.join(""));
}
// learn: Analyse with learning on; extra: more log lines
async function intelHost({ learn = false, extra = [] } = {}) {
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: `intel-page-${threatDb++}` });
  const base = [];
  for (let d = 1; d <= 4; d++) for (let s = 1; s <= 12; s++) base.push(aggAt(`10.30.0.${s}`, INTEL_DAY - d * 86400 + 9 * 3600 + s * 60, [[`10.40.${s}.1`, "445/tcp"], ["52.96.1.10", "443/tcp"]]));
  base.sort((x, y) => x.start - y.start || (x.entity < y.entity ? -1 : 1));
  await A.call("loadFiles", { purpose: "baseline", files: [sessionsFile(base)] });
  await A.call("buildBaseline", { mode: "replace" });
  await A.call("setConfig", { cfg: { intel_list: parseIntelList(INTEL_TYPED).entries } });
  await A.call("loadFiles", { purpose: "live", files: [intelLog(extra)] });
  await A.call("detect", { learn });
  return A;
}
const intelBadges = (node) => findAll(node, (el) => el.getAttribute?.("role") === "img" && (el.getAttribute("aria-label") || "").startsWith("listed by threat intel"));

test("page: Threat IPs with threat intel (WP8): tile 7, the coverage line, the Intel column (listed badge, not listed), the contact-only row, the panel's hit line with the listing and its weight", LIMIT_SLOW, async () => {
  const A = await intelHost();
  const page = await appPage(A, "threats", { ui: threatsUi });
  await settle(10);
  assert.deepEqual(tileParts(page, "Threat intel"), { value: "2", note: "0 attempted only · 0 listed source IPs · 0 common addresses not counted · whole load", button: true, pressed: "false" });
  const cov = find(page.root, (el) => el.hasAttribute?.("data-intel-coverage"));
  assert.equal(cov?.textContent, "Threat intel: the built-in list and your indicators were matched against all traffic of the loaded range (2 contact rows).");
  const head = findAll(srcTable(page), (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼?]/g, "").trim());
  assert.deepEqual(head, ["Level", "Score", "Source IP", "Patterns", "Intel", "Flagged", "Flows", "Blocked share", "Baseline"]);
  assert.deepEqual(srcIps(page).sort(), ["10.30.0.5", "10.30.0.99"]);
  const c5 = cellsOf(srcRow(page, "10.30.0.5"));
  const [badge] = intelBadges(c5[4]);
  assert.equal(badge?.textContent, "listed");
  assert.equal(badge.getAttribute("aria-label"), "listed by threat intel: your list (feed-b)");
  assert.ok(c5[4].textContent.includes("185.220.101.47"));
  // the contact-only row: no analysed session, its listing in the Intel cell
  const c99 = cellsOf(srcRow(page, "10.30.0.99")).map((td) => td.textContent);
  assert.deepEqual([c99[0], c99[4].includes("203.0.113.77"), c99[6]], ["no analysed session", true, "0 analysed"]);
  // its standing in the baseline, recorded at detection like every analysed source IP's (WP8 fix R1, spec 3.11): never
  // "run made before 0.5.0"
  assert.equal(c99[8], "new in a known /24");
  // no clean session was learned: no learned-with-listed note
  assert.ok(!find(page.root, (el) => el.hasAttribute?.("data-intel-learned")));
  // every row: a source IP without a listed contact reads "not listed" (whole load)
  await choose(showSelect(page), "all");
  await settle(6);
  assert.equal(cellsOf(srcRow(page, "10.30.0.1"))[4].textContent, "not listed");
  // the contact-only row's panel: its Baseline line names its class
  await click(srcRow(page, "10.30.0.99"));
  await settle(10);
  const base99 = find(page.root, (el) => el.localName === "dd" && el.previousSibling?.textContent === "Baseline");
  assert.ok(base99?.textContent.startsWith("new in a known /24; 0 sessions in the baseline"), base99?.textContent);
  assert.ok(!base99.textContent.includes("before 0.5.0"));
  // the panel: one line per hit, with the listing, its weight and Events in Search
  await click(srcRow(page, "10.30.0.5"));
  await settle(10);
  const dd = find(page.root, (el) => el.localName === "dd" && el.previousSibling?.textContent === "Threat intel");
  assert.ok(dd.textContent.includes("185.220.101.47 (listed destination, peer 10.30.0.5): permitted, "), dd.textContent);
  assert.ok(dd.textContent.includes("6 flows, 0 blocked") && dd.textContent.includes("analysed sessions and whole load · your list (feed-b) (weight 80)"), dd.textContent);
  assert.ok(find(dd, (el) => el.localName === "a" && el.textContent === "Events in Search"));
  page.close();
});

test("page: Anomalies' listed chip (aria-label with the listing) and the filter word listed; the session panel's Threat intel section", LIMIT_SLOW, async () => {
  const A = await intelHost();
  const page = await appPage(A, "anomalies", { ui: threatsUi });
  await settle(8);
  const [chip] = intelBadges(page.root);
  assert.equal(chip?.getAttribute("aria-label"), "listed by threat intel: your list (feed-b)");
  assert.equal(chip.getAttribute("title"), "Listed: your list (feed-b)");
  const rows = () => findAll(tableIn(page.root, "Anomalies") || page.root, (el) => el.localName === "tr" && el.hasAttribute("data-row-key")).map((tr) => tr.getAttribute("data-row-key"));
  const filter = find(page.root, (el) => el.localName === "input" && (el.getAttribute("placeholder") || "").startsWith("Filter source IP"));
  assert.ok(filter.getAttribute("placeholder").includes("listed"));
  const sid = A.run.anomalies.find((a) => a.entity === "10.30.0.5").session_id;
  await type(filter, "listed");
  await settle(8);
  assert.deepEqual(rows(), [sid]);
  await type(filter, "feed-b");
  await settle(8);
  assert.deepEqual(rows(), [sid]);
  await type(filter, "");
  await settle(8);
  // the session panel: its listed address, role, outcome, flows, service, listing and weight, and Events in Search
  await click(find(page.root, (el) => el.localName === "tr" && el.getAttribute("data-row-key") === sid));
  await settle(10);
  const sec = find(page.root, (el) => el.getAttribute?.("role") === "group" && el.getAttribute("aria-label") === "Threat intel");
  assert.ok(sec, "the Threat intel section");
  const line = find(sec, (el) => (el.getAttribute?.("class") || "").includes("fp-intel-line"));
  assert.ok(line.textContent.startsWith("185.220.101.47 (contacted): permitted, "), line.textContent);
  assert.ok(line.textContent.includes("6 flows, 443/tcp · your list (feed-b) (weight 80)"), line.textContent);
  assert.ok(find(line, (el) => el.localName === "a" && el.textContent === "Events in Search"));
  assert.ok(sec.textContent.includes("the run's contacts: whole load"));
  page.close();
});

test("page: the Overview's Threat intel tile opens Threat IPs on Show Intel; the Data tab's line for a file load; Destinations' Intel column", LIMIT_SLOW, async () => {
  const A = await intelHost();
  const page = await appPage(A, "overview", { ui: threatsUi });
  await settle(8);
  const t = tileParts(page, "Threat intel");
  assert.deepEqual([t.value, t.note, t.button], ["2", "0 attempted only · 0 listed source IPs · 0 common addresses not counted · whole load", true]);
  assert.ok(!find(page.root, (el) => el.hasAttribute?.("data-intel-coverage")), "whole load: no coverage note on the Overview");
  await click(tileOf(page, "Threat intel"));
  await settle(10);
  assert.equal(page.selected(), "Threat IPs");
  assert.equal(showSelect(page).value, "intel");
  await page.open("Data & baseline");
  const line = find(page.root, (el) => el.hasAttribute?.("data-intel-line"));
  assert.equal(line?.textContent, "Listed addresses matched over all 152 parsed flows"); // 12 x 12 + 6 + 2
  await page.open("Destinations");
  await settle(8);
  const table = find(page.root, (el) => el.localName === "table");
  assert.ok(findAll(table, (el) => el.localName === "th").some((th) => th.textContent.startsWith("Intel")));
  const row = (dst) => find(table, (el) => el.localName === "tr" && el.getAttribute("data-row-key") === dst);
  const ths = findAll(table, (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼?]/g, "").trim());
  const at = ths.indexOf("Intel");
  assert.equal(cellsOf(row("185.220.101.47"))[at].textContent, "listed");
  assert.equal(cellsOf(row("10.40.1.1"))[at].textContent, "not listed");
  page.close();
  // every intel source off in Settings (WP8 fix R5): the Data tab's line says so instead of claiming the flows were matched
  await A.call("setConfig", { cfg: { intel_builtin: false, intel_list: [] } });
  const off = await appPage(A, "data", { ui: threatsUi });
  await settle(6);
  assert.equal(find(off.root, (el) => el.hasAttribute?.("data-intel-line"))?.textContent, INTEL_OFF_LINE);
  off.close();
});

test("page: Threat IPs notes the learned sessions with a listed contact (WP8 fix R3, spec 3.3, 4.6: shown, never acted on)", LIMIT_SLOW, async () => {
  // 10.30.0.6 contacts 203.0.113.77 once inside its clean 09:00 session; Analyse with learning on learns it
  const A = await intelHost({ learn: true, extra: [fgLine(INTEL_DAY + 9 * 3600 + 6 * 60 + 100, "10.30.0.6", "203.0.113.77", 443)] });
  const r6 = A.run.results.find((r) => r.entity === "10.30.0.6");
  assert.deepEqual([r6.types, r6.intel?.o], [[], 1], "a clean session with a usable permitted listed contact");
  assert.ok(A.run.learned > 0);
  assert.equal(A.run.intel.learned_with_listed, 1);
  const page = await appPage(A, "threats", { ui: threatsUi });
  await settle(10);
  const note = find(page.root, (el) => el.hasAttribute?.("data-intel-learned"));
  assert.equal(note?.textContent, learnedListedNote(1));
  // beside the learned note
  assert.ok(find(page.root, (el) => el.localName === "p" && el.textContent === learnedNote(A.run.learned)));
  page.close();
});

test("page: Settings → Threat intelligence (WP8): the fields with their help, the engine's texts for a refused entry, Save through setConfig, the built-in table and its indicators, the 0.5.1 line, the open run's record", LIMIT_SLOW, async () => {
  const A = await intelHost();
  const page = await appPage(A, "settings", { ui: threatsUi });
  const card = page.card("Threat intelligence");
  assert.ok(card, "the card");
  assert.ok(card.textContent.includes(INTEL_CARD_SUB));
  const f = (k) => page.field(`fp-set-${k}`);
  for (const k of ["intel_builtin", "intel_list", "intel_ignore", "intel_min_weight", "intelContacts"]) {
    assert.ok(f(k), k);
    assert.ok((f(k).getAttribute("aria-describedby") || "").includes(`fp-set-${k}-help`), k);
  }
  // each field's label names it alone (label for=), as the other cards' fields
  for (const [k, text] of [["intel_list", "Your indicators"], ["intel_ignore", "Ignore"], ["intel_min_weight", "Minimum weight"]]) {
    assert.equal(find(card, (el) => el.localName === "label" && el.getAttribute("for") === `fp-set-${k}`)?.textContent, text, k);
  }
  assert.equal(page.field("fp-set-intel_list-help").textContent, INTEL_LIST_HELP);
  assert.ok(INTEL_LIST_HELP.includes("A label with a comma and no weight ends with a comma (203.0.113.7, feed a, b,)"));
  assert.equal(page.field("fp-set-intel_ignore-help").textContent, INTEL_IGNORE_HELP);
  assert.ok(INTEL_IGNORE_HELP.includes("A reason with no expiry whose last comma part reads as an expiry"));
  assert.equal(page.field("fp-set-intelContacts-help").textContent, INTEL_CONTACTS_HELP);
  assert.equal(f("intel_list").value, "45.77.12.9, feed-a\n185.220.101.47, feed-b, 80\n203.0.113.77, feed-c");
  assert.equal(f("intel_builtin").checked, true);
  const builtin = page.field("fp-set-intel_builtin-help").textContent;
  assert.ok(builtin.startsWith("CISA Sigma rule 261455 r1 v1 (TLP:CLEAR), retrieved 2026-12-18; 209 IP indicators (207 IPv4, 2 IPv6), all low confidence: "
    + "a contact can make a session at most suspected; 4 are shared egress addresses and never score. Table c261455@"), builtin);
  assert.ok(card.textContent.includes(INTEL_LOOKUP_LATER));
  assert.ok(!/ip_intel|Check now|lookup field/i.test(card.textContent.replace(INTEL_LOOKUP_LATER, "")), "no lookup fields (planned for 0.5.2)");
  const openRun = find(card, (el) => el.hasAttribute?.("data-intel-open-run"));
  assert.ok(openRun.textContent.includes("your list: ok, 3 entries, 2 listed addresses in this run"), openRun.textContent);
  // Show indicators: decoded by the engine when opened
  const details = find(card, (el) => el.localName === "details");
  details.setAttribute("open", "");
  details.dispatchEvent({ type: "toggle", bubbles: false, defaultPrevented: false, cancelBubble: false, preventDefault() {}, stopPropagation() {} });
  await settle(8);
  assert.equal(page.sent("intelIndicators") !== undefined, true);
  const ind = tableIn(card, "Built-in indicators");
  assert.equal(bodyRows(ind).length, 209);
  assert.equal(bodyRows(ind).filter((tr) => tr.textContent.includes("shared egress")).length, 4);
  // a refused entry: the engine's own text, the field marked, nothing sent
  const bad = "10.1.2.3, private";
  await type(f("intel_list"), bad);
  const n = page.calls.filter((c) => c.method === "setConfig").length;
  await click(page.button("Save settings"));
  assert.ok(page.toasts().some((t) => t === `Settings not saved: ${parseIntelList(bad).errors[0]}`), page.toasts().join(" | "));
  assert.equal(f("intel_list").getAttribute("aria-invalid"), "true");
  assert.equal(page.calls.filter((c) => c.method === "setConfig").length, n);
  await type(f("intel_min_weight"), "101");
  await click(page.button("Save settings"));
  assert.ok(page.toasts().some((t) => t.includes("Minimum weight must be a whole number between 0 and 100 (got 101)")), page.toasts().join(" | "));
  assert.equal(f("intel_min_weight").getAttribute("aria-invalid"), "true");
  // valid values: saved through setConfig, the changed ones only
  await type(f("intel_min_weight"), "5");
  await type(f("intel_list"), "198.51.100.9, partner, 70");
  await type(f("intel_ignore"), "45.77.12.9, ticket 7,");
  await toggle(f("intelContacts"));
  await click(page.button("Save settings"));
  assert.deepEqual(page.sent("setConfig"), { cfg: { intel_min_weight: 5, intel_list: [{ entry: "198.51.100.9", label: "partner", weight: 70 }],
    intel_ignore: [{ entry: "45.77.12.9", reason: "ticket 7", expires: "" }] }, settings: { intelContacts: false } });
  assert.deepEqual([A.cfg.intel_min_weight, A.cfg.intel_list.length, A.settings.intelContacts], [5, 1, false]);
  page.close();
});

test("page: a run stored by 0.4.1 (fixture): Threat IPs' Intel cells and tile 7 and the Overview's tile say – with the reason", LIMIT_SLOW, async () => {
  const fx = JSON.parse(readFileSync(new URL("./fixtures/run_041.json", import.meta.url), "utf8"));
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "run041-page" });
  await A.call("loadFiles", { purpose: "baseline", files: [textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: fx.session_params, sessions: fx.baseline_sessions }))] });
  await A.call("buildBaseline", { mode: "replace" });
  await A.db.setValue("run", fx.run);
  await A.db.setValue("run_aggs", fx.run_aggs);
  const B = new EngineHost(() => {}, { openDb });
  await B.call("init", { dbName: "run041-page" });
  const page = await appPage(B, "threats", { ui: threatsUi });
  await settle(10);
  const t = tileParts(page, "Threat intel");
  assert.deepEqual([t.value, t.note], ["–", REASON.before_050]);
  await choose(showSelect(page), "all");
  await settle(6);
  const head = findAll(srcTable(page), (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼?]/g, "").trim());
  const dash = find(cellsOf(srcRow(page, "10.30.0.5"))[head.indexOf("Intel")], (el) => el.localName === "span" && el.textContent === "–");
  assert.equal(dash?.getAttribute("title"), REASON.before_050);
  await page.open("Overview");
  await settle(6);
  assert.deepEqual([tileParts(page, "Threat intel").value, tileParts(page, "Threat intel").note], ["–", REASON.before_050]);
  page.close();
});

test("page: Settings → Threat intelligence and the unsaved-changes dot (0.4.1 rules): an edit of the lists or the setting marks the tab while another is shown, is kept, and goes once saved or typed back; another tab's save of the same list clears it", LIMIT_SLOW, async () => {
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb }), B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "intel-dot" });
  await B.call("init", { dbName: "intel-dot" });
  const page = await appPage(A, "settings");
  const marked = () => !!find(page.tab("Settings"), (el) => el.getAttribute("class") === "fp-tabdot");
  const list = () => page.field("fp-set-intel_list"), ignore = () => page.field("fp-set-intel_ignore"), contacts = () => page.field("fp-set-intelContacts");
  assert.equal(list().value, "");
  await type(list(), "203.0.113.7, partner, 80");
  await page.open("Overview");
  assert.ok(marked());
  assert.equal(page.tab("Settings").textContent, "Settings (unsaved changes)");
  await page.open("Settings");
  assert.equal(list().value, "203.0.113.7, partner, 80");
  assert.ok(!marked(), "no mark on the tab shown");
  // typed back: nothing unsaved
  await type(list(), "");
  await page.open("Overview");
  assert.ok(!marked());
  // the setting and the ignore list mark the tab too
  await page.open("Settings");
  await toggle(contacts());
  await page.open("Overview");
  assert.ok(marked());
  await page.open("Settings");
  await toggle(contacts());
  await type(ignore(), "198.51.100.4, ticket 7,");
  await page.open("Overview");
  assert.ok(marked());
  // saved: the mark goes, and the list reads back as typed
  await page.open("Settings");
  await type(list(), "203.0.113.7, partner, 80");
  await click(page.button("Save settings"));
  await settle(6);
  assert.deepEqual(page.sent("setConfig"), { cfg: { intel_list: [{ entry: "203.0.113.7", label: "partner", weight: 80 }],
    intel_ignore: [{ entry: "198.51.100.4", reason: "ticket 7", expires: "" }] }, settings: {} });
  // (the saved lists as the engine formats them: "ticket 7" does not read as an expiry, so it needs no closing comma)
  assert.deepEqual([list().value, ignore().value], ["203.0.113.7, partner, 80", "198.51.100.4, ticket 7"]);
  await page.open("Overview");
  assert.ok(!marked(), "nothing unsaved after Save");
  // an edit another tab then saves with the same list: no longer unsaved
  await page.open("Settings");
  await type(list(), "203.0.113.7, partner, 80\n203.0.113.8, feed a, b,");
  await page.open("Overview");
  assert.ok(marked());
  await B.call("setConfig", { cfg: { intel_list: parseIntelList("203.0.113.7, partner, 80\n203.0.113.8, feed a, b,").entries } });
  await page.open("Data & baseline");
  assert.ok(!marked());
  page.close();
});

test("page: Threat IPs' External scope has no Intel column (WP8, measured too wide at 1600 px): a listed external source shows its listing under its address", LIMIT_SLOW, async () => {
  const TD = threatRun().run.results.find((r) => r.entity === "198.51.100.7").start;
  const A = await threatHost({ over: { intel: { sources: [{ id: "builtin", status: "ok" }], contacts: { status: "ok" }, listed: { "198.51.100.7": [0] }, common: {},
    hits: [{ addr: "198.51.100.7", peer: "10.0.0.24", dir: "in", usable: true, outcome: "permitted", flows: 6, blocked: 0, sent: 100, rcvd: 0,
             first: TD, last: TD + 40, window: "range", service: "22/tcp" }] } } });
  const page = await appPage(A, "threats", { ui: threatsUi });
  await click(find(page.root, (el) => el.localName === "button" && el.textContent === "External" && el.parentNode?.getAttribute("role") === "group"));
  await settle(10);
  await choose(showSelect(page), "all");
  await settle(6);
  const head = findAll(srcTable(page), (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼?]/g, "").trim());
  assert.ok(!head.includes("Intel"));
  const ipCell = cellsOf(srcRow(page, "198.51.100.7"))[2];
  const inIp = find(ipCell, (el) => el.hasAttribute?.("data-intel-in-ip"));
  assert.ok(inIp, "the listing under the address");
  assert.equal(intelBadges(inIp).length, 1);
  assert.ok(inIp.textContent.startsWith("listed") && inIp.textContent.includes("198.51.100.7"), inIp.textContent);
  // the other scopes keep the column, the same row's cell there
  await click(find(page.root, (el) => el.localName === "button" && el.textContent === "All" && el.parentNode?.getAttribute("role") === "group"));
  await settle(10);
  const all = findAll(srcTable(page), (el) => el.localName === "th").map((th) => th.textContent.replace(/[▲▼?]/g, "").trim());
  assert.equal(all[4], "Intel");
  assert.equal(intelBadges(cellsOf(srcRow(page, "198.51.100.7"))[4]).length, 1);
  assert.ok(!find(cellsOf(srcRow(page, "198.51.100.7"))[2], (el) => el.hasAttribute?.("data-intel-in-ip")));
  page.close();
});
