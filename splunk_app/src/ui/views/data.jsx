import { useContext, useState, useEffect, useRef } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, CopyButton } from "../components.jsx";
import { fmtNum, fmtTime, fmtWhen, fmtBytes, download } from "../format.js";
import { csrfFromCookie } from "../../splunk/rest.js";
import { parseHosts } from "../../splunk/spl.js";

const PRESETS = {
  baseline: [["-8d@d|-1d@d", "Previous 7 days"], ["-15d@d|-1d@d", "Previous 14 days"], ["-31d@d|-1d@d", "Previous 30 days"]],
  live: [["-4h@m|now", "Last 4 hours"], ["-24h@h|now", "Last 24 hours"], ["-1d@d|@d", "Yesterday"], ["-7d@d|now", "Last 7 days"]],
};

function TimeRange({ purpose, earliest, latest, onChange }) {
  const key = `${earliest}|${latest}`;
  const presets = PRESETS[purpose];
  return (
    <div class="fp-row">
      <label class="fp-field">Range
        <select class="fp-input" value={presets.some(([k]) => k === key) ? key : "custom"} onChange={(e) => {
          if (e.target.value !== "custom") { const [a, b] = e.target.value.split("|"); onChange(a, b); }
        }}>
          {presets.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          <option value="custom">Custom…</option>
        </select>
      </label>
      <label class="fp-field">Earliest<input value={earliest} onChange={(e) => onChange(e.target.value, latest)} style={{ width: "120px" }} /></label>
      <label class="fp-field">Latest<input value={latest} onChange={(e) => onChange(earliest, e.target.value)} style={{ width: "120px" }} /></label>
    </div>
  );
}

function DropZone({ label, onFiles, multiple = true, accept }) {
  const [over, setOver] = useState(false);
  const input = useRef(null);
  return (
    <div class={`fp-drop ${over ? "over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
         onDrop={(e) => { e.preventDefault(); setOver(false); onFiles([...e.dataTransfer.files]); }}>
      <div>{label}</div>
      <div class="fp-row" style={{ justifyContent: "center", marginTop: "8px" }}>
        <button class="fp-btn sm" type="button" onClick={() => input.current.click()}>Choose files…</button>
      </div>
      <input ref={input} type="file" multiple={multiple} accept={accept} style={{ display: "none" }} onChange={(e) => { onFiles([...e.target.files]); e.target.value = ""; }} />
    </div>
  );
}

const HOST_HINT = {
  baseline: "Empty: every source (recommended). A baseline of only some hosts makes most peers look rare and leaves the other hosts without history.",
  live: "Empty: every source. Listed hosts get the same sessions and scores as in a full search, and Splunk reads only their events; "
    + "only CLUSTER, which needs 3 or more hosts alike, sees fewer hosts. Replaces Settings → Sources for this search.",
};

function HostFilter({ purpose, value, onInput }) {
  const { errors } = parseHosts(value);
  return (
    <label class="fp-field" style={{ marginTop: "8px" }}>Only these source IPs (optional)
      <input value={value} placeholder="e.g. 10.1.2.3, 10.1.5.0/24" spellcheck={false} autocomplete="off"
             aria-invalid={errors.length ? "true" : "false"} onInput={(e) => onInput(e.target.value)} />
      {errors.length > 0
        ? <span class="fp-errtext fp-small" role="alert">{errors[0]}{errors.length > 1 ? ` (and ${errors.length - 1} more)` : ""}</span>
        : <span class="fp-muted fp-small">{HOST_HINT[purpose]}</span>}
    </label>
  );
}

const listHosts = (hosts, n = 5) => (hosts.length > n ? `${hosts.slice(0, n).join(", ")} and ${hosts.length - n} more` : hosts.join(", "));

// Ask the browser not to evict our IndexedDB data (secure contexts only; Chrome decides silently).
const askPersist = () => { try { navigator.storage?.persist?.(); } catch { /* not available */ } };

const readFiles = (files) => Promise.all(files.map(async (f) => ({ name: f.name, data: await f.arrayBuffer() })));

const NO_SESSIONS = {
  raw: "No sessions found. Check that the fortiprint_traffic macro (or the base search in Settings) names your FortiGate index.",
  datamodel: "No sessions found. Check that the CIM macro cim_Network_Traffic_indexes includes your FortiGate index, and that the data model filter in Settings (the fortiprint_dm_filter macro) matches your FortiGate sourcetypes.",
  tstats: "No sessions found. Check that the CIM macro cim_Network_Traffic_indexes includes your FortiGate index, that the data model filter in Settings matches your FortiGate sourcetypes, and, with 'Accelerated summaries only', that the range has been summarized.",
};
const SOURCE_NAME = { raw: "raw events", datamodel: "data model events", tstats: "accelerated data model (tstats)" };
const READERS = { events: "events (raw or data model)", tstats: "accelerated data model (tstats)" };

function DatasetSummary({ ds }) {
  if (!ds) return null;
  const src = ds.source || {};
  return (
    <dl class="fp-kv" style={{ margin: "10px 0" }}>
      <dt>Loaded</dt><dd><b>{fmtNum(ds.sessions)}</b> sessions from <b>{fmtNum(ds.hosts)}</b> hosts{ds.edges ? ` · ${fmtNum(ds.edges)} edges` : ""}</dd>
      {ds.from && <><dt>Span</dt><dd>{fmtTime(ds.from)} → {fmtTime(ds.to)}</dd></>}
      <dt>Source</dt><dd>{src.kind === "splunk" ? `Splunk ${SOURCE_NAME[src.mode || "raw"] || "raw events"}${src.dataModel ? ` of ${src.dataModel}` : ""}, ${src.earliest} → ${src.latest} (${src.searches > 1 ? `${src.searches} time-sliced searches` : `job ${src.sid}`}, ${src.events ? `${fmtNum(src.events)} events → ` : ""}${fmtNum(src.rows)} rows)` : (src.files || []).join(", ")}</dd>
      {src.sourceIps?.length > 0 && <><dt>Source IPs</dt><dd>only {listHosts(src.sourceIps)}</dd></>}
      {src.warnings?.length > 0 && <><dt>Warnings</dt><dd class="fp-warntext">{src.warnings.map((w) => <div key={w}>⚠ {w}</div>)}</dd></>}
    </dl>
  );
}

export function DataView() {
  const { engine, env, status, runOp, toast, refresh, setTab } = useContext(Ctx);
  const s = status.settings;
  const [range, setRange] = useState({ be: s.baselineEarliest, bl: s.baselineLatest, de: s.detectEarliest, dl: s.detectLatest });
  const [hostText, setHostText] = useState({ baseline: (s.baselineSourceIps || []).join(", "), live: (s.detectSourceIps || []).join(", ") });
  const hostsOf = (purpose) => parseHosts(hostText[purpose]);
  const [learn, setLearn] = useState(!!s.learn);
  const [spl, setSpl] = useState(null);
  const [tuned, setTuned] = useState(status.tune);
  // the SPL card shows what "Search Splunk" under Detect runs: its range and its source IPs
  useEffect(() => {
    const { hosts, errors } = hostsOf("live");
    engine.call("getSpl", { sourceIps: errors.length ? [] : hosts }).then((r) => setSpl(r.edges), () => setSpl(null));
  }, [status.cfg, status.settings, hostText.live]);

  const saveRanges = (patch) => engine.call("setConfig", { settings: patch });
  const loadSplunk = async (purpose) => {
    const [earliest, latest] = purpose === "baseline" ? [range.be, range.bl] : [range.de, range.dl];
    const { hosts, errors } = hostsOf(purpose);
    if (errors.length) return; // shown under the field; the button is disabled too
    await saveRanges(purpose === "baseline" ? { baselineEarliest: earliest, baselineLatest: latest, baselineSourceIps: hosts }
      : { detectEarliest: earliest, detectLatest: latest, detectSourceIps: hosts });
    const csrf = csrfFromCookie(document.cookie, env.port); // fresh: it changes when the user logs in again
    const r = await runOp("loadSplunk", { purpose, earliest, latest, csrf, sourceIps: hosts }).catch(() => null);
    if (r && !r.sessions && hosts.length) {
      toast(`No sessions found for ${listHosts(hosts)}. Check the addresses, that they sent traffic in this range (at least `
        + `Settings → Minimum flows per session), and that a search without source IPs finds FortiGate traffic.`, "warn");
    } else if (r && !r.sessions) toast(NO_SESSIONS[s.source] || NO_SESSIONS.raw, "warn"); // the shipped macro names no index, so on most roles it searches only the default indexes
    else if (r && !r.source?.warnings?.length) toast(`Loaded ${fmtNum(r.sessions)} sessions from Splunk`); // warnings are toasted by the engine log
  };
  const loadFiles = async (purpose, files) => {
    if (!files.length) return;
    const r = await runOp("loadFiles", { purpose, files: await readFiles(files) }).catch(() => null);
    if (r?.imported) toast(`Imported baseline (${fmtNum(r.sessions)} sessions)`);
    else if (r) toast(`Loaded ${fmtNum(r.sessions)} sessions`);
  };
  const b = status.baseline;
  const dsB = status.datasets.baseline, dsL = status.datasets.live;

  return (
    <div class="fp-steps">
      <Card title="Baseline · learn normal behaviour" sub="Pull historical FortiGate traffic, cut it into per-source sessions (first 15 minutes after 30 minutes of silence) and store one fingerprint vector per session in the in-browser vector database.">
        <dl class="fp-kv">
          <dt>Current baseline</dt><dd>{b.sessions ? <><b>{fmtNum(b.sessions)}</b> sessions · {fmtNum(b.hosts)} host profiles · built {fmtWhen(b.built_at || b.imported_at)}</> : "none yet"}</dd>
          {b.from && <><dt>Covers</dt><dd>{fmtTime(b.from)} → {fmtTime(b.to)}</dd></>}
          {b.sourceIps?.length > 0 && <><dt>Source IPs</dt><dd>only {listHosts(b.sourceIps)}<span class="fp-warntext fp-small" style={{ marginLeft: "8px" }}>peers look rarer than they are: rebuild without a source IP filter for normal use</span></dd></>}
          {b.readers?.length > 0 && <><dt>Read from</dt><dd>{b.readers.map((r) => READERS[r] || r).join(" and ")}{b.readers.length > 1 && <span class="fp-warntext fp-small" style={{ marginLeft: "8px" }}>mixed sources: rebuild from one</span>}</dd></>}
        </dl>
        <div class="fp-grid cols-2" style={{ marginTop: "12px" }}>
          <div>
            <h3>From Splunk</h3>
            {env.inSplunk ? <>
              <TimeRange purpose="baseline" earliest={range.be} latest={range.bl} onChange={(a, z) => setRange((r) => ({ ...r, be: a, bl: z }))} />
              <HostFilter purpose="baseline" value={hostText.baseline} onInput={(v) => setHostText((h) => ({ ...h, baseline: v }))} />
              <div class="fp-row" style={{ marginTop: "8px" }}><button class="fp-btn" type="button" disabled={hostsOf("baseline").errors.length > 0} onClick={() => loadSplunk("baseline")}>Search Splunk</button></div>
            </> : <p class="fp-muted fp-small">Open this page inside Splunk Web to search Splunk directly.</p>}
          </div>
          <div>
            <h3>From files</h3>
            <DropZone label="FortiGate logs (key=value or CSV), an SPL edge export (CSV), a fortiprint export (JSON), a Python state directory's files, or a .fpvdb baseline bundle"
                      onFiles={(f) => loadFiles("baseline", f)} />
          </div>
        </div>
        <DatasetSummary ds={dsB} />
        <div class="fp-row" style={{ marginTop: "8px" }}>
          <button class="fp-btn primary" type="button" disabled={!dsB?.sessions} onClick={() => runOp("buildBaseline", { mode: "replace" }).then(() => { toast("Baseline built"); askPersist(); }).catch(() => {})}>Build baseline</button>
          <button class="fp-btn" type="button" disabled={!dsB?.sessions || !b.sessions} onClick={() => runOp("buildBaseline", { mode: "append" }).then(() => toast("Baseline extended")).catch(() => {})}>Append to baseline</button>
          <span style={{ flex: 1 }} />
          <button class="fp-btn sm" type="button" disabled={!b.sessions} onClick={async () => {
            const r = await runOp("exportBundle", {}, { refreshAfter: false }).catch(() => null);
            if (r) download(`fortiprint-baseline-${new Date().toISOString().slice(0, 10)}.fpvdb`, r.data);
          }}>Export baseline (.fpvdb)</button>
        </div>
      </Card>

      <Card title="Thresholds" sub="OUTLIER = nearest baseline session less similar than the outlier threshold. CLUSTER = sessions from 3+ different hosts more similar to each other than the cluster threshold. Auto-tune derives the outlier threshold from the baseline's own leave-one-out similarities; clusters also need key signals and no near-exact baseline match (cluster_max_nn), so their threshold is set by hand.">
        <div class="fp-row">
          <span>Outlier <b>{status.cfg.outlier_threshold}</b> · Cluster <b>{status.cfg.cluster_threshold}</b></span>
          <button class="fp-btn" type="button" disabled={b.sessions < 10} onClick={async () => { const t = await runOp("tune", {}).catch(() => null); if (t) setTuned(t); }}>Auto-tune from baseline</button>
          {tuned && <>
            <span class="fp-muted">suggested outlier <b>{tuned.suggested_outlier_threshold}</b></span>
            <button class="fp-btn sm" type="button" onClick={async () => {
              await engine.call("setConfig", { cfg: { outlier_threshold: tuned.suggested_outlier_threshold } });
              await refresh(); toast("Thresholds applied");
            }}>Apply</button>
          </>}
          <button class="fp-link" type="button" onClick={() => setTab("vdb")}>distribution charts →</button>
        </div>
      </Card>

      <Card title="Detect · hunt OUTLIER and CLUSTER sessions" sub="Fingerprint recent sessions against the baseline, search the vector database for each one's nearest neighbours, and group near-identical sessions across hosts.">
        <div class="fp-grid cols-2">
          <div>
            <h3>From Splunk</h3>
            {env.inSplunk ? <>
              <TimeRange purpose="live" earliest={range.de} latest={range.dl} onChange={(a, z) => setRange((r) => ({ ...r, de: a, dl: z }))} />
              <HostFilter purpose="live" value={hostText.live} onInput={(v) => setHostText((h) => ({ ...h, live: v }))} />
              <div class="fp-row" style={{ marginTop: "8px" }}><button class="fp-btn" type="button" disabled={hostsOf("live").errors.length > 0} onClick={() => loadSplunk("live")}>Search Splunk</button></div>
            </> : <p class="fp-muted fp-small">Open this page inside Splunk Web to search Splunk directly.</p>}
          </div>
          <div>
            <h3>From files</h3>
            <DropZone label="FortiGate logs, an SPL edge export (CSV) or a fortiprint export (JSON)" onFiles={(f) => loadFiles("live", f)} />
          </div>
        </div>
        <DatasetSummary ds={dsL} />
        <div class="fp-row" style={{ marginTop: "8px" }}>
          <button class="fp-btn primary" type="button" disabled={!dsL?.sessions || !b.sessions} onClick={async () => {
            await engine.call("setConfig", { settings: { learn } });
            const r = await runOp("detect", { learn }).catch(() => null);
            if (r) { toast(`${r.summary.anomalies} anomalies in ${fmtNum(r.summary.sessions)} sessions`); setTab("overview"); }
          }}>Analyse</button>
          <label class="fp-check"><input type="checkbox" checked={learn} onChange={(e) => setLearn(e.target.checked)} /> fold clean sessions into the baseline afterwards</label>
          {!b.sessions && <span class="fp-muted fp-small">Build or import a baseline first.</span>}
          {status.run?.warnings?.map((w) => <span key={w} class="fp-warntext fp-small" role="status">Last run: {w}</span>)}
          {b.outdated && <span class="fp-warntext fp-small">This baseline was built by an older version and flags too much: rebuild it above.</span>}
          {status.run && <button class="fp-btn sm" type="button" onClick={() => runOp("detect", { rescore: true }).then(() => toast("Last run re-scored with the current thresholds")).catch(() => {})}>Re-score last run</button>}
        </div>
      </Card>

      <Card title="The SPL behind it" sub={`Runs as your Splunk user through Splunk Web; it returns one row per (session, peer, service). Reading from ${SOURCE_NAME[s.source] || SOURCE_NAME.raw}: change that in Settings → Data source.`}>
        <pre class="fp-pre">{spl || "…"}</pre>
        <div class="fp-row" style={{ marginTop: "8px" }}>
          <CopyButton text={spl || ""} toast={toast} label="Copy SPL" />
          {env.inSplunk && spl && <a class="fp-btn sm" target="_blank" rel="noopener" href={env.searchUrl(spl, range.de, range.dl)}>Open in Search</a>}
        </div>
      </Card>
    </div>
  );
}
