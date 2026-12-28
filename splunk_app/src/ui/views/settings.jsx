import { useContext, useState, useEffect, useMemo } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card } from "../components.jsx";
import { dmFilterWarnings, DEFAULT_DATA_MODEL } from "../../splunk/spl.js";
import { p99Help, optionsWith, CAP_OUTLIER_OFF, INTEL_CARD_SUB, builtinTableText, INTEL_LIST_HELP, INTEL_IGNORE_HELP, INTEL_LOOKUP_LATER,
  INTEL_GUARD_TEXT, INTEL_COMMON_TEXT, openRunIntelLines } from "../triage.js";
import { GROUPS, checkSettingsForm, refusedText, engineRefusal, settingsFields, savedElsewhereNote, SAVED_ELSEWHERE_ID, SETTINGS_SAME,
  settingsToSave, pendingFields, sourceErrors, CAMPAIGN_FIELDS, INTEL_FIELDS, formCfg, clearHistoryQuestion } from "../settingsform.js";
import { savedElsewhere } from "../drafts.js";
import { useDraft } from "../usedraft.js";

// [value, label, help] for settings.source
const SOURCES = [
  ["raw", "Raw events (base search)",
    "Reads raw FortiGate traffic logs from the base search below. The reference source: statistics and start logs are skipped, ip-conn counts as blocked, and flows are timed by the FortiGate's own eventtime. Timeouts and resets count as allowed: firewall logs show the policy decision, not whether a connection succeeded."],
  ["datamodel", "CIM data model: events (datamodel command)",
    "The same raw events, chosen by the CIM Network_Traffic model (its tags and the cim_Network_Traffic_indexes macro) with every field kept. Results match raw events, at the same speed. Use it when the model already knows where your FortiGate data lives. Needs Splunk CIM and the Fortinet FortiGate add-on. Timeouts and resets count as allowed: firewall logs show the policy decision, not whether a connection succeeded."],
  ["tstats", "CIM data model: accelerated summaries (tstats)",
    "Reads the accelerated data model's summaries. Only the model's fields exist, so each FortiOS session's start, statistics and close logs (same session id, same day) are merged into one flow, ip-conn (failed connections) counts as allowed, not blocked, and flows are timed by Splunk's _time, usually whole seconds. Build the baseline and run detection from this same source. It is not faster than raw events (FortiPrint needs a row per connection, which summaries cannot shorten), and where the range is not summarized it falls back to raw events and is slower still. UTM blocks count as blocked."],
];

export function SettingsView() {
  const { engine, env, status, setStatus, refresh, refuseBusy, toast, drafts, focus, setFocus, run } = useContext(Ctx);
  // The fields, filled from the stored config and settings (settingsform.js settingsFields): a field not edited follows them
  // (a refresh, another tab's save the engine took over); an edited one keeps what was typed until Save or Reset to
  // defaults (drafts.js), also while another view is shown: the draft is kept in drafts.current.settings (app.jsx unmounts
  // this view when another tab of the page is chosen, and marks the Settings tab while the kept draft has edits). An edited
  // field another tab saved with another value is listed in a note above the buttons, if Save would send or refuse it
  // (settingsform.js pendingFields, as the tab's mark counts: not a field the chosen data source hides, which Save leaves as
  // stored). A number field is compared as the number it reads as ("0.950" is the stored 0.95: not edited, never listed).
  const { draft, edit, take, reset } = useDraft(settingsFields(status.cfg, status.settings), SETTINGS_SAME, drafts.current.settings);
  // kept at each render, not in an effect: a tab chosen right after a keystroke unmounts the view before its effects run
  drafts.current.settings = draft;
  const v = draft.values;
  const cfg = formCfg(v);
  const nets = v.internal_nets, baseSearch = v.baseSearch, sliceEvents = v.sliceEvents;
  // as typed (a data model field emptied stays empty while it is edited; a save fills the default in)
  const src = { source: v.source, dataModel: v.dataModel, dmFilter: v.dmFilter, dmSummariesOnly: v.dmSummariesOnly };
  // the annotation lists, one entry per line
  const approved = v.approved_sources, roles = v.asset_roles;
  const pending = pendingFields(draft, status);
  const elsewhere = savedElsewhere(draft, SETTINGS_SAME).filter((k) => pending.includes(k));
  // the fields a save refused: each stays marked (aria-invalid and a note beside it) until its value passes the save's
  // checks again or the form is filled again (its save, Reset to defaults); the note follows the value as it is edited
  const [refused, setRefused] = useState({});

  const form = { cfg, nets, sliceEvents, approved, roles, intelList: v.intel_list, intelIgnore: v.intel_ignore };
  // Show indicators: the built-in table's indicators, decoded by the engine when the disclosure is first opened
  const [indicators, setIndicators] = useState(null);
  const showIndicators = (e) => {
    const el = e.currentTarget;
    if (!(el.open ?? el.hasAttribute("open")) || indicators) return;
    engine.call("intelIndicators").then((d) => setIndicators(d.indicators), (err) => toast(err.message || String(err), "error"));
  };
  const live = useMemo(() => (Object.keys(refused).length ? checkSettingsForm(form, status.cfg).problems : []),
    [refused, draft.values, status.cfg]);
  const marks = Object.fromEntries(live.filter((p) => refused[p.key]).map((p) => [p.key, p]));
  useEffect(() => {
    const keep = Object.keys(refused).filter((k) => marks[k]);
    if (keep.length < Object.keys(refused).length) setRefused(Object.fromEntries(keep.map((k) => [k, true])));
  }, [live]);
  // a field another view asked to open (Campaigns → Approve a source…: the line it added is at the end): focused once, with
  // the caret after the text
  useEffect(() => {
    const k = focus?.settingsField;
    if (!k) return;
    setFocus((f) => ({ ...f, settingsField: null }));
    const el = document.getElementById(`fp-set-${k}`);
    if (!el) return;
    el.focus();
    try { el.setSelectionRange(el.value.length, el.value.length); } catch { /* not a text field */ }
    el.scrollIntoView?.({ block: "center" });
  }, [focus?.settingsField]);
  // Clear campaign history…: the numbers for its question are read when it is pressed
  const clearHistory = async () => {
    if (refuseBusy()) return;
    let h = {};
    try { h = (await engine.call("campaigns", { scope: "days", summary: true })).history || {}; } catch (e) { toast(e.message, "error"); return; }
    if (!confirm(clearHistoryQuestion(h))) return;
    try { await engine.call("clear", { what: "campaigns" }); } catch (e) { toast(e.message, "error"); return; }
    await refresh();
    toast("Campaign history cleared");
  };
  // A field is a div holding a label element (for=) with the label alone, so the input's name is the label: the note and the help
  // beside it are its description (aria-describedby), never part of the name. The refusal itself is announced once, by the
  // toast (role=alert); the note has no live role, so editing a refused field (its note follows the value) announces nothing.
  // field(k, help): the input's id, aria-describedby (the note while marked, then the help when the field has one) and
  // aria-invalid while marked.
  const field = (k, help = true) => {
    const ids = [marks[k] && `fp-set-${k}-err`, help && `fp-set-${k}-help`].filter(Boolean);
    return { id: `fp-set-${k}`, ...(ids.length ? { "aria-describedby": ids.join(" ") } : {}), ...(marks[k] ? { "aria-invalid": "true" } : {}) };
  };
  // the note beside a marked field (a function, not a component: a component made here would be a new one each render)
  const markNote = (k) => (marks[k] ? <span id={`fp-set-${k}-err`} class="fp-small fp-errtext">{marks[k].note}</span> : null);
  // one field of a card, GROUPS' or the Campaigns card's (settingsform.js), also a function: its value is the form's (cfg holds
  // the config fields; a setting, as Keep a campaign history, is read from the form's values)
  const fieldBox = ([k, label, text, type, o]) => {
    // a setting for sessions cut with a session cap: without the cap chosen above (saved or not) it stays editable,
    // since a stored run or a file cut with the cap still uses it, and its help says so
    const capOff = !!o.needsCap && Number(cfg.session_cap) === 0;
    const help = text + p99Help(status.tune, k) + (capOff ? CAP_OUTLIER_OFF : "");
    const helpText = <span id={`fp-set-${k}-help`} class="fp-small" style={{ color: "var(--text-tertiary)" }}>{help}</span>;
    return type === "checkbox" ? (
      <div class="fp-field" key={k} title={help}>
        <label class="fp-check"><input type="checkbox" checked={!!(o.setting ? v[k] : cfg[k])} onChange={(e) => edit(k, e.target.checked)} {...field(k)} /> {label}</label>
        {helpText}
      </div>
    ) : (
      <div class="fp-field" key={k} title={help}>
        <label for={`fp-set-${k}`}>{label}</label>
        {type === "select" ? (
          <select value={cfg[k]} onChange={(e) => edit(k, e.target.value)} {...field(k)}>{optionsWith(o.options, cfg[k]).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        ) : type === "optional" ? (
          <input type="number" class="fp-hinted" min={o.min} max={o.max} step={o.step || 1} value={cfg[k] ?? ""} placeholder="same as OUTLIER"
                 onInput={(e) => edit(k, e.target.value)} {...field(k)} />
        ) : <input type="number" min={o.min} max={o.max} step={o.step || 1} value={cfg[k]} onInput={(e) => edit(k, e.target.value)} {...field(k)} />}
        {markNote(k)}
        {helpText}
      </div>
    );
  };

  const save = async () => {
    // settingsform.js settingsToSave: the form's checks, and only the values changed on this page (another tab's save since
    // the form was filled keeps the rest); a field the chosen data source hides keeps its saved value
    const s = settingsToSave(v, status);
    if (s.problems.length) {
      setRefused(Object.fromEntries(s.problems.map((p) => [p.key, true])));
      toast(refusedText(s.problems), "error");
      return;
    }
    if (s.sourceErrors.length) { toast(s.sourceErrors.join("; "), "error"); return; }
    if (refuseBusy()) return; // another operation runs: the engine would refuse the save (the edits are kept)
    let saved;
    try {
      saved = await engine.call("setConfig", { cfg: s.cfg, settings: s.settings });
    } catch (e) {
      // the engine's own refusal names config keys: the fields' labels instead, and the fields marked
      const r = engineRefusal(e.message || e);
      if (r.keys.length) setRefused(Object.fromEntries(r.keys.map((k) => [k, true])));
      toast(`Settings not saved: ${r.text}`, "error");
      return;
    }
    setRefused({});
    // the form shows what was saved, at once (its fields are no longer edited)
    setStatus(saved);
    reset(settingsFields(saved.cfg, saved.settings));
    await refresh();
    toast("Settings saved");
  };
  // Use the saved values: the note and its button go, so the focus moves to the first listed field (it now holds the saved
  // value; the note lists only fields the page shows), else to Save settings: a keyboard or screen reader user keeps their
  // place instead of being sent back to the page's start
  const useSaved = () => {
    const keys = elsewhere;
    take(keys);
    (keys.map((k) => document.getElementById(`fp-set-${k}`)).find(Boolean) || document.getElementById("fp-set-save"))?.focus();
  };
  const dmErrs = src.source === "raw" ? [] : sourceErrors(src, "dataModel");
  const filterErrs = src.source === "raw" ? [] : sourceErrors(src, "dmFilter");

  return (
    <div class="fp-steps">
      <Card title="Data source" sub="Where FortiPrint reads FortiGate traffic from. The defaults can be redefined for every user of the app in Settings → Advanced search → Search macros.">
        <label class="fp-field">Read traffic from
          <select id="fp-set-source" value={src.source} onChange={(e) => edit("source", e.target.value)}>
            {SOURCES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>{SOURCES.find(([v]) => v === src.source)?.[2]}</span>
        </label>
        {src.source === "raw" ? (
          <label class="fp-field" style={{ marginTop: "10px" }}>Base search (default: the fortiprint_traffic macro)
            <textarea id="fp-set-baseSearch" rows="2" value={baseSearch} onInput={(e) => edit("baseSearch", e.target.value)} spellcheck={false} />
          </label>
        ) : <><div class="fp-grid cols-2" style={{ marginTop: "10px" }}>
          <label class="fp-field" title="The data model and its root dataset, whose name prefixes the fields (All_Traffic.src ...).">Data model (Model.Dataset)
            <input id="fp-set-dataModel" value={src.dataModel} placeholder={DEFAULT_DATA_MODEL} onInput={(e) => edit("dataModel", e.target.value)} spellcheck={false} />
            {dmErrs.map((w) => <span key={w} class="fp-small fp-errtext" role="alert">{w}</span>)}
          </label>
          <label class="fp-field" title="A where-clause filter that keeps only FortiGate traffic. Use fields every summary has (sourcetype, index, host, source) or the model's own (All_Traffic.vendor_product ...). Left empty, the fortiprint_dm_filter macro is used; index=* reads every event the model holds.">Filter (empty: the fortiprint_dm_filter macro)
            <input id="fp-set-dmFilter" value={src.dmFilter} placeholder="`fortiprint_dm_filter`" onInput={(e) => edit("dmFilter", e.target.value)} spellcheck={false} />
            {filterErrs.map((w) => <span key={w} class="fp-small fp-errtext" role="alert">{w}</span>)}
            {dmFilterWarnings(src).map((w) => <span key={w} class="fp-small fp-warntext" role="status">{w}</span>)}
          </label>
        </div>
          {/* below the grid, not in it: a third grid item would narrow the two inputs on wide screens */}
          {src.source === "tstats" && (
            <label class="fp-field" style={{ marginTop: "10px" }} title="summariesonly=true: read only what the acceleration has already summarized. Recent data not yet summarized is silently left out, and a range reaching past the summary range comes back partly summarized (summaries are built per index bucket), so keep baseline ranges inside it.">
              <span class="fp-check"><input id="fp-set-dmSummariesOnly" type="checkbox" checked={!!src.dmSummariesOnly} onChange={(e) => edit("dmSummariesOnly", e.target.checked)} /> Accelerated summaries only</span>
              <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>Faster, but skips time the acceleration has not summarized yet.</span>
            </label>
          )}
        </>}
        <div class="fp-field" style={{ marginTop: "10px" }} title="Long time ranges are searched in consecutive slices, each its own Splunk job aimed at about this many events. The app also keeps each job under your role's search disk quota (a job peaks at up to about 45 MB per million events) and retries a slice smaller if Splunk finalizes it. At tens of millions of events a day, set this to about a quarter of a day's events and give analysts about 90 MB of disk quota per million of it. Reading accelerated summaries (tstats) also uses about 100–170 MB per million events of the search head's temporary disk, which the quota does not count: lower this if that disk is tight.">
          <label for="fp-set-sliceEvents">Events per Splunk search job (time slicing)</label>
          <input type="number" min="100000" step="500000" value={sliceEvents} onInput={(e) => edit("sliceEvents", e.target.value)} {...field("sliceEvents", false)} />
          {markNote("sliceEvents")}
        </div>
        <div class="fp-field" style={{ marginTop: "10px" }}>
          <label for="fp-set-internal_nets">Internal networks (CIDR, one per line)</label>
          <textarea rows="5" value={nets} onInput={(e) => edit("internal_nets", e.target.value)} spellcheck={false} {...field("internal_nets", false)} />
          {markNote("internal_nets")}
        </div>
      </Card>
      {GROUPS.map(([title, sub, fields]) => (
        <Card key={title} title={title} sub={sub}>
          <div class="fp-grid cols-3">{fields.map(fieldBox)}</div>
        </Card>
      ))}
      <Card title="Approved sources and asset roles" sub="Annotations only: they never change signals or scores, and take effect on the next run or re-score.">
        <div class="fp-grid cols-2">
          <div class="fp-field">
            <label for="fp-set-approved_sources">Approved sources</label>
            <textarea rows="5" value={approved} onInput={(e) => edit("approved_sources", e.target.value)} spellcheck={false}
                      placeholder="10.30.5.10/32, vulnerability scanner, SecOps, 2027-06-30" {...field("approved_sources")} />
            {markNote("approved_sources")}
            <span id="fp-set-approved_sources-help" class="fp-small" style={{ color: "var(--text-tertiary)" }}>One entry per line: CIDR, purpose, owner, expiry (YYYY-MM-DD, optional), e.g. <span class="fp-mono">10.30.5.10/32, vulnerability scanner, SecOps, 2027-06-30</span>. Lines starting with # are ignored.</span>
          </div>
          <div class="fp-field">
            <label for="fp-set-asset_roles">Asset roles</label>
            <textarea rows="5" value={roles} onInput={(e) => edit("asset_roles", e.target.value)} spellcheck={false} placeholder="10.30.0.0/16, server" {...field("asset_roles")} />
            {markNote("asset_roles")}
            <span id="fp-set-asset_roles-help" class="fp-small" style={{ color: "var(--text-tertiary)" }}>One entry per line: CIDR, role, e.g. <span class="fp-mono">10.30.0.0/16, server</span>. The most specific range wins.</span>
          </div>
        </div>
      </Card>
      <Card title="Threat intelligence" sub={INTEL_CARD_SUB}>
        <div class="fp-field" title={builtinTableText(status.intelTable, status.intelTableVersions)}>
          <label class="fp-check"><input type="checkbox" checked={!!cfg.intel_builtin} onChange={(e) => edit("intel_builtin", e.target.checked)} {...field("intel_builtin")} /> {INTEL_FIELDS[0][1]}</label>
          <span id="fp-set-intel_builtin-help" class="fp-small" style={{ color: "var(--text-tertiary)" }}>{builtinTableText(status.intelTable, status.intelTableVersions)}</span>
          {!status.intelTable?.error && <details class="fp-small" onToggle={showIndicators}>
            <summary>Show indicators</summary>
            {!indicators ? <div class="fp-muted" role="status">Loading…</div> : (
              <div style={{ maxHeight: "240px", overflow: "auto" }}>
                <table class="fp-table" aria-label="Built-in indicators">
                  <thead><tr><th>Id</th><th>Address</th><th>Shared</th></tr></thead>
                  <tbody>{indicators.map((x) => <tr key={x.id}><td class="fp-mono">{x.id}</td><td class="fp-mono">{x.value}</td><td>{x.shared ? "shared egress" : ""}</td></tr>)}</tbody>
                </table>
              </div>)}
          </details>}
        </div>
        <div class="fp-grid cols-2" style={{ marginTop: "10px" }}>
          <div class="fp-field">
            <label for="fp-set-intel_list">Your indicators</label>
            <textarea rows="5" value={v.intel_list} onInput={(e) => edit("intel_list", e.target.value)} spellcheck={false}
                      placeholder="203.0.113.7, partner feed, 80" {...field("intel_list")} />
            {markNote("intel_list")}
            <span id="fp-set-intel_list-help" class="fp-small" style={{ color: "var(--text-tertiary)" }}>{INTEL_LIST_HELP}</span>
          </div>
          <div class="fp-field">
            <label for="fp-set-intel_ignore">Ignore</label>
            <textarea rows="5" value={v.intel_ignore} onInput={(e) => edit("intel_ignore", e.target.value)} spellcheck={false}
                      placeholder="203.0.113.7, known partner, 2027-06-30" {...field("intel_ignore")} />
            {markNote("intel_ignore")}
            <span id="fp-set-intel_ignore-help" class="fp-small" style={{ color: "var(--text-tertiary)" }}>{INTEL_IGNORE_HELP}</span>
          </div>
        </div>
        <div class="fp-grid cols-2" style={{ marginTop: "10px" }}>{INTEL_FIELDS.slice(1).map(fieldBox)}</div>
        <p class="fp-small" style={{ color: "var(--text-tertiary)", margin: "10px 0 0" }}>{INTEL_LOOKUP_LATER}</p>
        <p class="fp-small" style={{ color: "var(--text-tertiary)", margin: "6px 0 0" }}>{INTEL_GUARD_TEXT} {INTEL_COMMON_TEXT}</p>
        {run?.intel && <div class="fp-small" style={{ marginTop: "6px" }} data-intel-open-run>
          <b>The open run</b>{run.intel.status === "off" ? <div class="fp-muted">threat intel was off</div>
            : openRunIntelLines(run.intel).map((l) => <div key={l} class="fp-muted">{l}</div>)}
        </div>}
      </Card>
      <Card title="Campaigns" sub="Campaigns link flagged sessions within a run and, with the history kept, across days. Display only: they change no assessment.">
        <div class="fp-grid cols-3">{CAMPAIGN_FIELDS.map(fieldBox)}</div>
        <div class="fp-row" style={{ marginTop: "10px" }}>
          <button class="fp-btn" type="button" onClick={clearHistory}>Clear campaign history…</button>
          <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>Saving a change of the days, the similarity or the approved sources links the kept history again at once.</span>
        </div>
      </Card>
      {elsewhere.length > 0 && <div class="fp-row" style={{ alignItems: "flex-start" }}>
        <p id={SAVED_ELSEWHERE_ID} class="fp-note" role="status" style={{ margin: 0, flex: "1 1 320px" }}>{savedElsewhereNote(elsewhere, draft.stored)}</p>
        <button class="fp-btn sm" type="button" aria-describedby={SAVED_ELSEWHERE_ID} onClick={useSaved}>Use the saved values</button>
      </div>}
      <div class="fp-row">
        <button id="fp-set-save" class="fp-btn primary" type="button" onClick={save}>Save settings</button>
        <button class="fp-btn" type="button" onClick={async () => {
          // every field shows the defaults, edited or not
          if (!refuseBusy() && confirm("Reset all settings to the defaults?")) { setRefused({}); const st = await engine.call("resetConfig"); setStatus(st); reset(settingsFields(st.cfg, st.settings)); await refresh(); toast("Defaults restored"); }
        }}>Reset to defaults</button>
      </div>
      <Card title="About this page" sub="Everything below the Splunk search runs in this browser tab.">
        <dl class="fp-kv">
          <dt>Splunk</dt><dd>{env.inSplunk ? `${env.version || "Splunk Web"} · user ${env.user} · app ${env.app}` : "not running inside Splunk Web"}</dd>
          <dt>Engine</dt><dd>{engine.mode === "worker" ? "module Web Worker" : "page thread (Web Worker unavailable)"}</dd>
          <dt>Vector store</dt><dd>{status.persistent ? "IndexedDB (this browser profile only)" : "memory only - data is lost on reload"}</dd>
          <dt>Static files</dt><dd class="fp-mono">{env.staticBase}</dd>
          <dt>Libraries</dt><dd>Preact, ECharts, sigma.js + graphology (ForceAtlas2, noverlap), umap-js - all bundled with the app</dd>
        </dl>
      </Card>
    </div>
  );
}
