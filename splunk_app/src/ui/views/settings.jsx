import { useContext, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, BLOCKED_HELP } from "../components.jsx";
import { dmFilterWarnings, validateSource, DEFAULT_DATA_MODEL } from "../../splunk/spl.js";
import { parseApprovedSources, parseAssetRoles, formatApprovedSources, formatAssetRoles } from "../../engine/config.js";
import { p99Help, SESSION_CAP_HELP, RARE_PEER_HELP, AUTH_REPEAT_HELP } from "../triage.js";

// [key, label, help, type, {min, max, step}]
const GROUPS = [
  ["Sessions (the \"post-logon\" window)", "Changing these changes what a session is: rebuild the baseline afterwards.", [
    ["idle_gap", "Idle gap (s)", "Silence that ends one activity session and lets the next one start.", "number", { min: 60, step: 60 }],
    ["window", "Window (s)", "How much of each session is fingerprinted, from its first flow. 0 = whole session.", "number", { min: 0, step: 60 }],
    ["session_cap", "Session cap", SESSION_CAP_HELP, "select", { numeric: true, options: [[0, "off"], [14400, "4 hours"], [21600, "6 hours"], [28800, "8 hours"], [43200, "12 hours"], [86400, "24 hours"]] }],
    ["min_flows", "Minimum flows", "Shorter sessions are skipped.", "number", { min: 1 }],
    ["sources", "Sources", "Which source IPs get sessions. A source IP list on the Data & baseline tab replaces this for that search.", "select", { options: [["internal", "internal only"], ["all", "all"]] }],
  ]],
  ["Key signals", "The signals named in the fingerprint text. Attack-type signals drive the attack assessment; the others describe execution and context.", [
    ["min_history", "Minimum history", "Sessions a source IP needs before novelty signals other than rare external peers fire.", "number", { min: 0 }],
    ["rare_peer_max_sources", "Rare peer: fewer source IPs than", RARE_PEER_HELP, "number", { min: 0 }],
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
    ["cluster_threshold", "CLUSTER threshold", "Similarity at or above this links sessions from different source IPs.", "number", { min: 0, max: 1, step: 0.001 }],
    ["cluster_min_hosts", "CLUSTER min hosts", "Distinct source IPs a cluster needs.", "number", { min: 2 }],
    ["cluster_require_signals", "CLUSTER needs signals", "Only sessions with a severity ≥ 2 signal can cluster (keeps routine jobs out).", "checkbox", {}],
  ]],
];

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
  const { engine, env, status, refresh, toast } = useContext(Ctx);
  const [cfg, setCfg] = useState(status.cfg);
  const [nets, setNets] = useState(status.cfg.internal_nets.join("\n"));
  const [baseSearch, setBaseSearch] = useState(status.settings.baseSearch);
  const [sliceEvents, setSliceEvents] = useState(status.settings.sliceEvents);
  const [src, setSrc] = useState(() => pickSource(status.settings));
  // the annotation lists, one entry per line
  const [approved, setApproved] = useState(() => formatApprovedSources(status.cfg.approved_sources));
  const [roles, setRoles] = useState(() => formatAssetRoles(status.cfg.asset_roles));
  useEffect(() => { setCfg(status.cfg); setNets(status.cfg.internal_nets.join("\n")); setBaseSearch(status.settings.baseSearch); setSliceEvents(status.settings.sliceEvents); setSrc(pickSource(status.settings));
                    setApproved(formatApprovedSources(status.cfg.approved_sources)); setRoles(formatAssetRoles(status.cfg.asset_roles)); },
            [status.cfg, status.settings]);

  const save = async () => {
    const internal = nets.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const bad = internal.filter((c) => !/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(c));
    if (bad.length) { toast(`Not CIDR: ${bad.join(", ")}`, "error"); return; }
    const out = {};
    for (const [, , fields] of GROUPS) for (const [k, , , type, o] of fields) out[k] = type === "number" || o?.numeric ? Number(cfg[k]) : cfg[k];
    if (Object.values(out).some((v) => typeof v === "number" && !Number.isFinite(v))) { toast("Every number must be filled in", "error"); return; }
    const slice = Number(sliceEvents);
    if (!Number.isFinite(slice) || slice < 100000) { toast("Events per search must be at least 100,000", "error"); return; }
    const ap = parseApprovedSources(approved), ar = parseAssetRoles(roles);
    const listErrs = [...ap.errors, ...ar.errors];
    if (listErrs.length) { toast(listErrs.length > 3 ? `${listErrs.slice(0, 3).join("; ")}; and ${listErrs.length - 3} more` : listErrs.join("; "), "error"); return; }
    out.approved_sources = ap.entries;
    out.asset_roles = ar.entries;
    // with raw events selected the data model fields are hidden: keep their saved values rather than
    // let an unfinished edit there block (or silently break) the save
    const dm = src.source === "raw" ? pickSource(status.settings)
      : { ...src, dataModel: src.dataModel.trim() || DEFAULT_DATA_MODEL, dmFilter: src.dmFilter.trim() };
    const errs = src.source === "raw" ? [] : sourceErrors(dm);
    if (errs.length) { toast(errs.join("; "), "error"); return; }
    try {
      await engine.call("setConfig", { cfg: { ...out, internal_nets: internal }, settings: {
        // likewise the base search, hidden under the data-model sources
        baseSearch: src.source === "raw" ? baseSearch.trim() || "`fortiprint_traffic`" : status.settings.baseSearch, sliceEvents: slice,
        source: src.source, dataModel: dm.dataModel, dmFilter: dm.dmFilter, dmSummariesOnly: !!dm.dmSummariesOnly,
      } });
    } catch (e) {
      toast(`Settings not saved: ${e.message || e}`, "error");
      return;
    }
    await refresh();
    toast("Settings saved");
  };
  const dmErrs = src.source === "raw" ? [] : sourceErrors(src, "dataModel");
  const filterErrs = src.source === "raw" ? [] : sourceErrors(src, "dmFilter");

  return (
    <div class="fp-steps">
      <Card title="Data source" sub="Where FortiPrint reads FortiGate traffic from. The defaults can be redefined for every user of the app in Settings → Advanced search → Search macros.">
        <label class="fp-field">Read traffic from
          <select value={src.source} onChange={(e) => setSrc((x) => ({ ...x, source: e.target.value }))}>
            {SOURCES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>{SOURCES.find(([v]) => v === src.source)?.[2]}</span>
        </label>
        {src.source === "raw" ? (
          <label class="fp-field" style={{ marginTop: "10px" }}>Base search (default: the fortiprint_traffic macro)
            <textarea rows="2" value={baseSearch} onInput={(e) => setBaseSearch(e.target.value)} spellcheck={false} />
          </label>
        ) : <><div class="fp-grid cols-2" style={{ marginTop: "10px" }}>
          <label class="fp-field" title="The data model and its root dataset, whose name prefixes the fields (All_Traffic.src ...).">Data model (Model.Dataset)
            <input value={src.dataModel} placeholder={DEFAULT_DATA_MODEL} onInput={(e) => setSrc((x) => ({ ...x, dataModel: e.target.value }))} spellcheck={false} />
            {dmErrs.map((w) => <span key={w} class="fp-small fp-errtext" role="alert">{w}</span>)}
          </label>
          <label class="fp-field" title="A where-clause filter that keeps only FortiGate traffic. Use fields every summary has (sourcetype, index, host, source) or the model's own (All_Traffic.vendor_product ...). Left empty, the fortiprint_dm_filter macro is used; index=* reads every event the model holds.">Filter (empty: the fortiprint_dm_filter macro)
            <input value={src.dmFilter} placeholder="`fortiprint_dm_filter`" onInput={(e) => setSrc((x) => ({ ...x, dmFilter: e.target.value }))} spellcheck={false} />
            {filterErrs.map((w) => <span key={w} class="fp-small fp-errtext" role="alert">{w}</span>)}
            {dmFilterWarnings(src).map((w) => <span key={w} class="fp-small fp-warntext" role="status">{w}</span>)}
          </label>
        </div>
          {/* below the grid, not in it: a third grid item would narrow the two inputs on wide screens */}
          {src.source === "tstats" && (
            <label class="fp-field" style={{ marginTop: "10px" }} title="summariesonly=true: read only what the acceleration has already summarized. Recent data not yet summarized is silently left out, and a range reaching past the summary range comes back partly summarized (summaries are built per index bucket), so keep baseline ranges inside it.">
              <span class="fp-check"><input type="checkbox" checked={!!src.dmSummariesOnly} onChange={(e) => setSrc((x) => ({ ...x, dmSummariesOnly: e.target.checked }))} /> Accelerated summaries only</span>
              <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>Faster, but skips time the acceleration has not summarized yet.</span>
            </label>
          )}
        </>}
        <label class="fp-field" style={{ marginTop: "10px" }} title="Long time ranges are searched in consecutive slices, each its own Splunk job aimed at about this many events. The app also keeps each job under your role's search disk quota (a job peaks at up to about 45 MB per million events) and retries a slice smaller if Splunk finalizes it. At tens of millions of events a day, set this to about a quarter of a day's events and give analysts about 90 MB of disk quota per million of it. Reading accelerated summaries (tstats) also uses about 100–170 MB per million events of the search head's temporary disk, which the quota does not count: lower this if that disk is tight.">Events per Splunk search job (time slicing)
          <input type="number" min="100000" step="500000" value={sliceEvents} onInput={(e) => setSliceEvents(e.target.value)} />
        </label>
        <label class="fp-field" style={{ marginTop: "10px" }}>Internal networks (CIDR, one per line)
          <textarea rows="5" value={nets} onInput={(e) => setNets(e.target.value)} spellcheck={false} />
        </label>
      </Card>
      {GROUPS.map(([title, sub, fields]) => (
        <Card key={title} title={title} sub={sub}>
          <div class="fp-grid cols-3">
            {fields.map(([k, label, text, type, o]) => { const help = text + p99Help(status.tune, k); return (
              <label class="fp-field" key={k} title={help}>
                {type === "checkbox" ? (
                  <span class="fp-check"><input type="checkbox" checked={!!cfg[k]} onChange={(e) => setCfg((c) => ({ ...c, [k]: e.target.checked }))} /> {label}</span>
                ) : <>{label}
                  {type === "select" ? (
                    <select value={cfg[k]} onChange={(e) => setCfg((c) => ({ ...c, [k]: e.target.value }))}>{optionsWith(o.options, cfg[k]).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
                  ) : <input type="number" min={o.min} max={o.max} step={o.step || 1} value={cfg[k]} onInput={(e) => setCfg((c) => ({ ...c, [k]: e.target.value }))} />}
                </>}
                <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>{help}</span>
              </label>
            ); })}
          </div>
        </Card>
      ))}
      <Card title="Approved sources and asset roles" sub="Annotations only: they never change signals or scores, and take effect on the next run or re-score.">
        <div class="fp-grid cols-2">
          <label class="fp-field">Approved sources
            <textarea rows="5" value={approved} onInput={(e) => setApproved(e.target.value)} spellcheck={false}
                      placeholder="10.30.5.10/32, vulnerability scanner, SecOps, 2027-06-30" />
            <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>One entry per line: CIDR, purpose, owner, expiry (YYYY-MM-DD, optional), e.g. <span class="fp-mono">10.30.5.10/32, vulnerability scanner, SecOps, 2027-06-30</span>. Lines starting with # are ignored.</span>
          </label>
          <label class="fp-field">Asset roles
            <textarea rows="5" value={roles} onInput={(e) => setRoles(e.target.value)} spellcheck={false} placeholder="10.30.0.0/16, server" />
            <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>One entry per line: CIDR, role, e.g. <span class="fp-mono">10.30.0.0/16, server</span>. The most specific range wins.</span>
          </label>
        </div>
      </Card>
      <div class="fp-row">
        <button class="fp-btn primary" type="button" onClick={save}>Save settings</button>
        <button class="fp-btn" type="button" onClick={async () => { if (confirm("Reset all settings to the defaults?")) { await engine.call("resetConfig"); await refresh(); toast("Defaults restored"); } }}>Reset to defaults</button>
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

// a select's options, plus the current value when it is not one of them (e.g. a session cap set with the
// Python CLI and imported), so the page shows what is in use
function optionsWith(options, value) {
  return options.some(([v]) => String(v) === String(value)) ? options : [...options, [value, `${value} s`]];
}

// the engine's own checks on the data model fields (it refuses the save otherwise), worded for the page
function sourceErrors(x, only = null) {
  const v = { dataModel: x.dataModel.trim() || DEFAULT_DATA_MODEL, dmFilter: x.dmFilter.trim() };
  return validateSource(only ? { [only]: v[only] } : v).map((e) => e[0].toUpperCase() + e.slice(1));
}

function pickSource(st) {
  return { source: st.source || "raw", dataModel: st.dataModel || "Network_Traffic.All_Traffic",
           dmFilter: st.dmFilter ?? "`fortiprint_dm_filter`", dmSummariesOnly: !!st.dmSummariesOnly };
}
