import { useContext, useState, useEffect, useRef, useMemo } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, CopyButton, DataTable } from "../components.jsx";
import { fmtNum, fmtTime, fmtWhen, fmtBytes, download } from "../format.js";
import { csrfFromCookie } from "../../splunk/rest.js";
import { parseHosts, hostPushdownNote } from "../../splunk/spl.js";
import { pressHold, attachPressHold } from "../presshold.js";
import { cutPhrase, percentileRows, percentilesNote, futureText, LEGACY_BASELINE, LEGACY_RESCORE } from "../triage.js";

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

// what Splunk reads when the search is narrowed to the list (spl.js hostPushdown)
const NARROWED = {
  raw: "Splunk reads only the events that contain these addresses anywhere (for a range, the parts of the address it fixes; for an "
    + "IPv6 entry, at most its first 96 bits), so the search is usually much faster.",
  tstats: "Splunk reads only these addresses' summary rows (a range widened to its whole octets), so the search is usually much faster.",
};

// The hint under a source IP field: what an empty list means, what a list changes, and how fast it is with this
// source. oneSearch: whether the base search is one search command (undefined until the engine has checked).
function hostHint(purpose, value, { source, clusterMin, oneSearch }) {
  const { hosts, errors } = parseHosts(value);
  const head = hosts.length || errors.length ? "Replaces Settings → Sources for this search."
    : "Empty: the sources picked in Settings → Sources (internal only by default). A list replaces that setting for this search.";
  const what = purpose === "baseline"
    ? " Leave it empty for a baseline: FortiPrint judges an external peer by how many baseline source IPs reached it, so a baseline of a few "
      + "source IPs makes most external peers look rare, and other source IPs have no history."
    : ` Listed source IPs get the same sessions and scores as in a full search, except that CLUSTER (alike sessions from ${clusterMin} or more `
      + "source IPs) sees only the listed source IPs. A filtered search is cut into fewer time slices. A session's flows after the window "
      + "are counted only to the end of its slice's search, so the count can differ from a full search. When the session's last flow "
      + "comes no more than the idle gap before that end, it may still be running, and its evidence quality is rated limited."
      + (source === "tstats" ? " A long connection crossing a slice boundary can also count as one flow or two, which can change scores slightly." : "");
  if (!hosts.length || errors.length || (source === "raw" && oneSearch === undefined)) return head + what;
  return `${head}${what} ${hostPushdownNote(source, hosts, { oneSearch }) || NARROWED[source] || ""}`;
}

// Errors show once the field is left invalid or its search is clicked, in a polite live region outside the label
// whose line is kept when empty (.fp-errline): one line, cut if too long, so the count goes first.
function HostFilter({ purpose, value, onInput, checked, onCheck, hint }) {
  const id = `fp-hosts-${purpose}`;
  const { errors } = parseHosts(value);
  const bad = checked && errors.length > 0;
  // every render (each keystroke) would otherwise rework a list of up to 100 entries for both fields
  const hintText = useMemo(() => hostHint(purpose, value, hint), [purpose, value, hint.source, hint.clusterMin, hint.oneSearch]);
  const error = !bad ? "" : errors.length === 1 ? errors[0]
    : `${errors.length} problems: ${errors.slice(0, 3).join("; ")}${errors.length > 3 ? `; and ${errors.length - 3} more` : ""}`;
  return (
    <div class="fp-field" style={{ marginTop: "8px" }}>
      <label for={id}>Only these source IPs (optional)</label>
      <input id={id} value={value} placeholder="e.g. 10.1.2.3, 10.1.5.0/24" spellcheck={false} autocomplete="off"
             aria-invalid={bad ? "true" : "false"} aria-describedby={`${id}-err ${id}-hint`}
             onInput={(e) => onInput(e.target.value)} onBlur={() => { if (errors.length) onCheck(); }} />
      <span id={`${id}-err`} class="fp-errline" aria-live="polite">{bad && <span class="fp-errtext" title={error}>{error}</span>}</span>
      <span id={`${id}-hint`} class="fp-muted fp-small">{hintText}</span>
    </div>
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
      <dt>Loaded</dt><dd><b>{fmtNum(ds.sessions)}</b> sessions from <b>{fmtNum(ds.hosts)}</b> source IPs{ds.edges ? ` · ${fmtNum(ds.edges)} edges` : ""}</dd>
      {ds.from && <><dt>Span</dt><dd>{fmtTime(ds.from)} → {fmtTime(ds.to)}</dd></>}
      <dt>Source</dt><dd>{src.kind === "splunk" ? `Splunk ${SOURCE_NAME[src.mode || "raw"] || "raw events"}${src.dataModel ? ` of ${src.dataModel}` : ""}, ${src.earliest} → ${src.latest} (${src.searches > 1 ? `${src.searches} time-sliced searches` : `job ${src.sid}`}, ${src.events ? `${fmtNum(src.events)} events → ` : ""}${fmtNum(src.rows)} rows)` : (src.files || []).join(", ")}</dd>
      {src.sourceIps?.length > 0 && <><dt>Source IPs</dt><dd>only {listHosts(src.sourceIps)}</dd></>}
      {src.warnings?.length > 0 && <><dt>Warnings</dt><dd class="fp-warntext">{src.warnings.map((w) => <div key={w}>⚠ {w}</div>)}</dd></>}
      {src.notes?.length > 0 && <><dt>Notes</dt><dd>{src.notes.map((n) => <div key={n} class="fp-muted">{n}</div>)}</dd></>}
    </dl>
  );
}

const PERCENTILE_COLUMNS = [
  { key: "measure", label: "Measure", render: (r) => (r.title ? <span title={r.title}>{r.measure} <span class="fp-help" aria-hidden="true">?</span></span> : r.measure) },
  { key: "setting", label: "Setting", render: (r) => <span title={r.settingKey || undefined}>{r.setting}</span> },
  ...[["current", "Current"], ["p50", "p50"], ["p90", "p90"], ["p99", "p99"], ["max", "Max"], ["sessions", "Sessions"]]
    .map(([key, label]) => ({ key, label, num: true, sort: (r) => r.raw[key] })),
];

/** Baseline percentiles of the measures signal thresholds are compared with (the last auto-tune's, P2.7). */
function Percentiles({ tune, cfg }) {
  if (!tune || !Object.hasOwn(tune, "feature_percentiles")) return null; // no auto-tune yet, or one from an older version
  if (!tune.feature_percentiles) return tune.percentiles_note ? <p class="fp-small fp-muted" style={{ margin: "10px 0 0" }}>{tune.percentiles_note}</p> : null;
  return (
    <div style={{ marginTop: "12px" }}>
      <h3>Baseline percentiles (your data)</h3>
      <DataTable rowKey={(r) => r.key} rows={percentileRows(tune, cfg)} columns={PERCENTILE_COLUMNS} maxHeight={420} />
      <p class="fp-small fp-muted" style={{ margin: "6px 0 0" }}>{percentilesNote(tune)}</p>
    </div>
  );
}

export function DataView() {
  const { engine, env, status, runOp, toast, refresh, setTab } = useContext(Ctx);
  const s = status.settings;
  const [range, setRange] = useState({ be: s.baselineEarliest, bl: s.baselineLatest, de: s.detectEarliest, dl: s.detectLatest });
  const [hostText, setHostText] = useState({ baseline: (s.baselineSourceIps || []).join(", "), live: (s.detectSourceIps || []).join(", ") });
  const hostsOf = (purpose) => parseHosts(hostText[purpose]);
  // a field's errors show once it has been left or its search clicked, until its list is valid again
  const [hostChecked, setHostChecked] = useState({ baseline: false, live: false });
  const checkHosts = (purpose) => setHostChecked((c) => (c[purpose] ? c : { ...c, [purpose]: true }));
  const setHosts = (purpose, v) => {
    setHostText((h) => ({ ...h, [purpose]: v }));
    if (!parseHosts(v).errors.length) setHostChecked((c) => (c[purpose] ? { ...c, [purpose]: false } : c));
  };
  const [oneSearch, setOneSearch] = useState(undefined); // the base search is one search command (engine's check)
  const lastLive = useRef(parseHosts(hostText.live).hosts); // the last valid Detect list, which the SPL card shows
  const [learn, setLearn] = useState(!!s.learn);
  const [spl, setSpl] = useState(null);
  const tuned = status.tune; // the stored result: a Replace build or an import drops or replaces it
  // back to this window or tab: the base search may have changed meanwhile, so the SPL card asks again (the engine
  // keeps the parser's answer for a minute)
  const [shown, setShown] = useState(0);
  useEffect(() => {
    const again = () => { if (document.visibilityState !== "hidden") setShown((n) => n + 1); };
    window.addEventListener("focus", again);
    document.addEventListener("visibilitychange", again);
    return () => { window.removeEventListener("focus", again); document.removeEventListener("visibilitychange", again); };
  }, []);
  // A new answer can change the hints' length and so move the Search buttons below them: one that arrives during a
  // press waits until the press has ended (presshold.js)
  const hold = useMemo(() => pressHold(), []);
  useEffect(() => attachPressHold(hold), [hold]);
  // the SPL card shows what "Search Splunk" under Detect runs with its last valid source IP list (the range is the job's own)
  useEffect(() => {
    const { hosts, errors } = hostsOf("live");
    if (!errors.length) lastLive.current = hosts;
    const csrf = env.inSplunk ? csrfFromCookie(document.cookie, env.port) : null; // getSpl asks Splunk's parser (a POST)
    let current = true; // replies can come back out of order: only the latest call's counts
    const show = (apply) => { if (current) hold.show(apply); };
    engine.call("getSpl", { sourceIps: lastLive.current, csrf })
      .then((r) => show(() => { if (current) { setSpl(r.edges); setOneSearch(r.oneSearch); } }),
        () => show(() => { if (current) setSpl(null); }));
    return () => { current = false; };
  }, [status.cfg, status.settings, hostText.live, shown]);
  const hint = { source: s.source, clusterMin: status.cfg.cluster_min_hosts, oneSearch };

  const saveRanges = (patch) => engine.call("setConfig", { settings: patch });
  const loadSplunk = async (purpose) => {
    const [earliest, latest] = purpose === "baseline" ? [range.be, range.bl] : [range.de, range.dl];
    const { hosts, errors } = hostsOf(purpose);
    if (errors.length) { // shown under the field; focus it so the error is read out
      checkHosts(purpose);
      document.getElementById(`fp-hosts-${purpose}`)?.focus();
      return;
    }
    await saveRanges(purpose === "baseline" ? { baselineEarliest: earliest, baselineLatest: latest, baselineSourceIps: hosts }
      : { detectEarliest: earliest, detectLatest: latest, detectSourceIps: hosts });
    const csrf = csrfFromCookie(document.cookie, env.port); // fresh: it changes when the user logs in again
    const r = await runOp("loadSplunk", { purpose, earliest, latest, csrf, sourceIps: hosts }).catch(() => null);
    if (r && !r.sessions && hosts.length) {
      toast(`No sessions found for ${listHosts(hosts)}. Check the addresses, that they sent traffic in this range (at least `
        + `Settings → Minimum flows), and that a search without source IPs finds FortiGate traffic.`, "warn");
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
  const legacyBaseline = b.format === "legacy";
  // data written by a newer version: only a Replace build or an import may write (the engine refuses the rest)
  const future = futureText(status);
  // re-scoring needs a run and a baseline from this version (the engine refuses otherwise)
  const noRescore = future || (status.run?.legacy ? LEGACY_RESCORE : legacyBaseline ? LEGACY_BASELINE : null);

  return (
    <div class="fp-steps">
      <Card title="Baseline · learn normal behaviour" sub={`Pull historical FortiGate traffic, cut it into per-source sessions (${cutPhrase(status.cfg)}) and store one fingerprint vector per session in the in-browser vector database.`}>
        <dl class="fp-kv">
          <dt>Current baseline</dt><dd>{b.sessions ? <><b>{fmtNum(b.sessions)}</b> sessions{legacyBaseline && <span class="fp-tag" title={LEGACY_BASELINE}>legacy</span>} · {fmtNum(b.hosts)} source IP profiles · built {fmtWhen(b.built_at || b.imported_at)}</> : "none yet"}</dd>
          {b.from && <><dt>Covers</dt><dd>{fmtTime(b.from)} → {fmtTime(b.to)}</dd></>}
          {b.sourceIps?.length > 0 && <><dt>Source IPs</dt><dd>only {listHosts(b.sourceIps)}<span class="fp-warntext fp-small" style={{ marginLeft: "8px" }}>with few source IPs, external peers look rarer than they are and other source IPs have no history: rebuild without a source IP filter for normal use</span></dd></>}
          {b.readers?.length > 0 && <><dt>Read from</dt><dd>{b.readers.map((r) => READERS[r] || r).join(" and ")}{b.readers.length > 1 && <span class="fp-warntext fp-small" style={{ marginLeft: "8px" }}>mixed sources: rebuild from one</span>}</dd></>}
        </dl>
        <div class="fp-grid cols-2" style={{ marginTop: "12px" }}>
          <div>
            <h3>From Splunk</h3>
            {env.inSplunk ? <>
              <TimeRange purpose="baseline" earliest={range.be} latest={range.bl} onChange={(a, z) => setRange((r) => ({ ...r, be: a, bl: z }))} />
              <HostFilter purpose="baseline" value={hostText.baseline} onInput={(v) => setHosts("baseline", v)}
                          checked={hostChecked.baseline} onCheck={() => checkHosts("baseline")} hint={hint} />
              <div class="fp-row" style={{ marginTop: "8px" }}><button class="fp-btn" type="button" onClick={() => loadSplunk("baseline")}>Search Splunk</button></div>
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
          <button class="fp-btn" type="button" disabled={!dsB?.sessions || !b.sessions || !!future} title={future || undefined} onClick={() => runOp("buildBaseline", { mode: "append" }).then(() => toast("Baseline extended")).catch(() => {})}>Append to baseline</button>
          <span style={{ flex: 1 }} />
          <button class="fp-btn sm" type="button" disabled={!b.sessions} onClick={async () => {
            const r = await runOp("exportBundle", {}, { refreshAfter: false }).catch(() => null);
            if (r) download(`fortiprint-baseline-${new Date().toISOString().slice(0, 10)}.fpvdb`, r.data);
          }}>Export baseline (.fpvdb)</button>
        </div>
      </Card>

      <Card title="Thresholds" sub={`OUTLIER = nearest baseline session less similar than the outlier threshold. CLUSTER = sessions from ${status.cfg.cluster_min_hosts}+ different source IPs more similar to each other than the cluster threshold. Auto-tune derives the outlier threshold from the baseline's own leave-one-out similarities; clusters also need key signals and no near-exact baseline match (cluster_max_nn), so their threshold is set by hand.`}>
        <div class="fp-row">
          <span>Outlier <b>{status.cfg.outlier_threshold}</b> · Cluster <b>{status.cfg.cluster_threshold}</b></span>
          <button class="fp-btn" type="button" disabled={b.sessions < 10 || !!future} title={future || undefined} onClick={() => runOp("tune", {}).catch(() => {})}>Auto-tune from baseline</button>
          {tuned && <>
            <span class="fp-muted">suggested outlier <b>{tuned.suggested_outlier_threshold}</b></span>
            <button class="fp-btn sm" type="button" onClick={async () => {
              await engine.call("setConfig", { cfg: { outlier_threshold: tuned.suggested_outlier_threshold } });
              await refresh(); toast("Thresholds applied");
            }}>Apply</button>
          </>}
          <button class="fp-link" type="button" onClick={() => setTab("vdb")}>distribution charts →</button>
        </div>
        <Percentiles tune={tuned} cfg={status.cfg} />
      </Card>

      <Card title="Detect · hunt OUTLIER and CLUSTER sessions" sub="Fingerprint recent sessions against the baseline, search the vector database for each one's nearest neighbours, and group near-identical sessions across source IPs.">
        <div class="fp-grid cols-2">
          <div>
            <h3>From Splunk</h3>
            {env.inSplunk ? <>
              <TimeRange purpose="live" earliest={range.de} latest={range.dl} onChange={(a, z) => setRange((r) => ({ ...r, de: a, dl: z }))} />
              <HostFilter purpose="live" value={hostText.live} onInput={(v) => setHosts("live", v)}
                          checked={hostChecked.live} onCheck={() => checkHosts("live")} hint={hint} />
              <div class="fp-row" style={{ marginTop: "8px" }}><button class="fp-btn" type="button" onClick={() => loadSplunk("live")}>Search Splunk</button></div>
            </> : <p class="fp-muted fp-small">Open this page inside Splunk Web to search Splunk directly.</p>}
          </div>
          <div>
            <h3>From files</h3>
            <DropZone label="FortiGate logs, an SPL edge export (CSV) or a fortiprint export (JSON)" onFiles={(f) => loadFiles("live", f)} />
          </div>
        </div>
        <DatasetSummary ds={dsL} />
        <div class="fp-row" style={{ marginTop: "8px" }}>
          <button class="fp-btn primary" type="button" disabled={!dsL?.sessions || !b.sessions || legacyBaseline || !!future} onClick={async () => {
            await engine.call("setConfig", { settings: { learn } });
            const r = await runOp("detect", { learn }).catch(() => null);
            if (r) { toast(`${r.summary.anomalies} anomalies in ${fmtNum(r.summary.sessions)} sessions`); setTab("overview"); }
          }}>Analyse</button>
          <label class="fp-check"><input type="checkbox" checked={learn} onChange={(e) => setLearn(e.target.checked)} /> fold clean sessions into the baseline afterwards</label>
          {!b.sessions && <span class="fp-muted fp-small">Build or import a baseline first.</span>}
          {status.run?.warnings?.map((w) => <span key={w} class="fp-warntext fp-small" role="status">Last run: {w}</span>)}
          {future ? <span class="fp-warntext fp-small" role="status">{future}</span>
            : legacyBaseline ? <span class="fp-warntext fp-small" role="status">{LEGACY_BASELINE}</span>
            : b.outdated && <span class="fp-warntext fp-small">This baseline was built by an older version and flags too much: rebuild it above.</span>}
          {status.run && <button class="fp-btn sm" type="button" disabled={!!noRescore} title={noRescore || undefined}
                                 onClick={() => runOp("detect", { rescore: true }).then(() => toast("Last run re-scored with the current thresholds")).catch(() => {})}>Re-score last run</button>}
        </div>
      </Card>

      <Card title="The SPL behind it" sub={`Runs as your Splunk user through Splunk Web; it returns one row per (session, peer, service). Reading from ${SOURCE_NAME[s.source] || SOURCE_NAME.raw}: change that in Settings → Data source. It uses the Detect panel's source IPs, and Open in Search its time range.`}>
        <pre class="fp-pre">{spl || "…"}</pre>
        <div class="fp-row" style={{ marginTop: "8px" }}>
          <CopyButton text={spl || ""} toast={toast} label="Copy SPL" />
          {env.inSplunk && spl && <a class="fp-btn sm" target="_blank" rel="noopener" href={env.searchUrl(spl, range.de, range.dl)}>Open in Search</a>}
        </div>
        {/* below the buttons: it appears when the Detect field is left, which a press on them does */}
        {hostChecked.live && hostsOf("live").errors.length > 0 && <p class="fp-warntext fp-small" style={{ margin: "8px 0 0" }}>
          The source IP list under Detect is not valid, so this SPL is for the last valid one: {lastLive.current.length ? listHosts(lastLive.current) : "no source IPs"}.</p>}
      </Card>
    </div>
  );
}
