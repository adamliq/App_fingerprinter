import { useContext, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card } from "../components.jsx";

// [key, label, help, type, {min, max, step}]
const GROUPS = [
  ["Sessions (the \"post-logon\" window)", "Changing these changes what a session is: rebuild the baseline afterwards.", [
    ["idle_gap", "Idle gap (s)", "Silence that ends one activity session and lets the next one start.", "number", { min: 60, step: 60 }],
    ["window", "Window (s)", "How much of each session is fingerprinted, from its first flow. 0 = whole session.", "number", { min: 0, step: 60 }],
    ["min_flows", "Minimum flows", "Shorter sessions are skipped.", "number", { min: 1 }],
    ["sources", "Sources", "Which source IPs get sessions.", "select", { options: [["internal", "internal only"], ["all", "all"]] }],
  ]],
  ["Key signals", "The signals named in the fingerprint text, which also drive the heuristic verdict.", [
    ["min_history", "Minimum history", "Sessions a host needs before novelty signals fire.", "number", { min: 0 }],
    ["rare_peer_max_sources", "Rare peer: max sources", "An external peer seen from at most this many baseline hosts is rare.", "number", { min: 0 }],
    ["burst_window", "Burst window (s)", "Window for machine-speed fan-out.", "number", { min: 1 }],
    ["burst_distinct", "Burst distinct peers", "Distinct (peer, service) pairs inside the burst window.", "number", { min: 2 }],
    ["sweep_hosts", "Sweep hosts", "Hosts on one service that make a horizontal sweep.", "number", { min: 2 }],
    ["vscan_ports", "Scan ports", "Ports on one host that make a vertical scan.", "number", { min: 2 }],
    ["lateral_hosts", "Lateral hosts", "Internal hosts reached on admin services.", "number", { min: 1 }],
    ["deny_ratio", "Deny ratio", "Share of blocked flows.", "number", { min: 0, max: 1, step: 0.01 }],
    ["beacon_min_flows", "Beacon min flows", "Flows to one peer before periodicity is judged.", "number", { min: 3 }],
    ["beacon_max_cv", "Beacon max CV", "Coefficient of variation of inter-arrival times.", "number", { min: 0, max: 1, step: 0.01 }],
    ["upload_bytes", "Upload bytes", "Bytes sent to one peer.", "number", { min: 0, step: 1000000 }],
    ["upload_ratio", "Upload ratio", "Sent / received.", "number", { min: 1, step: 0.5 }],
  ]],
  ["Detection", "Takes effect on the next run (or re-score the last one).", [
    ["outlier_threshold", "OUTLIER threshold", "Nearest baseline similarity below this = OUTLIER.", "number", { min: -1, max: 1, step: 0.005 }],
    ["cluster_threshold", "CLUSTER threshold", "Cross-host similarity at or above this links sessions.", "number", { min: 0, max: 1, step: 0.001 }],
    ["cluster_min_hosts", "CLUSTER min hosts", "Distinct hosts a cluster needs.", "number", { min: 2 }],
    ["cluster_require_signals", "CLUSTER needs signals", "Only sessions with a severity ≥ 2 signal can cluster (keeps routine jobs out).", "checkbox", {}],
  ]],
];

export function SettingsView() {
  const { engine, env, status, refresh, toast } = useContext(Ctx);
  const [cfg, setCfg] = useState(status.cfg);
  const [nets, setNets] = useState(status.cfg.internal_nets.join("\n"));
  const [baseSearch, setBaseSearch] = useState(status.settings.baseSearch);
  const [sliceEvents, setSliceEvents] = useState(status.settings.sliceEvents);
  useEffect(() => { setCfg(status.cfg); setNets(status.cfg.internal_nets.join("\n")); setBaseSearch(status.settings.baseSearch); setSliceEvents(status.settings.sliceEvents); },
            [status.cfg, status.settings.baseSearch, status.settings.sliceEvents]);

  const save = async () => {
    const internal = nets.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const bad = internal.filter((c) => !/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(c));
    if (bad.length) { toast(`Not CIDR: ${bad.join(", ")}`, "error"); return; }
    const out = {};
    for (const [, , fields] of GROUPS) for (const [k, , , type] of fields) out[k] = type === "number" ? Number(cfg[k]) : cfg[k];
    if (Object.values(out).some((v) => typeof v === "number" && !Number.isFinite(v))) { toast("Every number must be filled in", "error"); return; }
    const slice = Number(sliceEvents);
    if (!Number.isFinite(slice) || slice < 100000) { toast("Events per search must be at least 100,000", "error"); return; }
    await engine.call("setConfig", { cfg: { ...out, internal_nets: internal }, settings: { baseSearch: baseSearch.trim() || "`fortiprint_traffic`", sliceEvents: slice } });
    await refresh();
    toast("Settings saved");
  };

  return (
    <div class="fp-steps">
      <Card title="Data source" sub="The base search that returns FortiGate traffic logs. The default is the fortiprint_traffic macro, which you can redefine in Settings → Advanced search → Search macros for every user of the app.">
        <label class="fp-field">Base search
          <textarea rows="2" value={baseSearch} onInput={(e) => setBaseSearch(e.target.value)} spellcheck={false} />
        </label>
        <label class="fp-field" style={{ marginTop: "10px" }} title="Long time ranges are searched in consecutive slices, each its own Splunk job aimed at about this many events. The app also keeps each job under your role's search disk quota (a job peaks at up to about 45 MB per million events) and retries a slice smaller if Splunk finalizes it. At tens of millions of events a day, set this to about a quarter of a day's events and give analysts about 90 MB of disk quota per million of it.">Events per Splunk search job (time slicing)
          <input type="number" min="100000" step="500000" value={sliceEvents} onInput={(e) => setSliceEvents(e.target.value)} />
        </label>
        <label class="fp-field" style={{ marginTop: "10px" }}>Internal networks (CIDR, one per line)
          <textarea rows="4" value={nets} onInput={(e) => setNets(e.target.value)} spellcheck={false} />
        </label>
      </Card>
      {GROUPS.map(([title, sub, fields]) => (
        <Card key={title} title={title} sub={sub}>
          <div class="fp-grid cols-3">
            {fields.map(([k, label, help, type, o]) => (
              <label class="fp-field" key={k} title={help}>
                {type === "checkbox" ? (
                  <span class="fp-check"><input type="checkbox" checked={!!cfg[k]} onChange={(e) => setCfg((c) => ({ ...c, [k]: e.target.checked }))} /> {label}</span>
                ) : <>{label}
                  {type === "select" ? (
                    <select value={cfg[k]} onChange={(e) => setCfg((c) => ({ ...c, [k]: e.target.value }))}>{o.options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
                  ) : <input type="number" min={o.min} max={o.max} step={o.step || 1} value={cfg[k]} onInput={(e) => setCfg((c) => ({ ...c, [k]: e.target.value }))} />}
                </>}
                <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>{help}</span>
              </label>
            ))}
          </div>
        </Card>
      ))}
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
