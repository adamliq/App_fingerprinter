import { useState, useEffect, useCallback, useRef, useMemo } from "preact/hooks";
import { createContext } from "preact";
import { fmtNum, fmtWhen } from "./format.js";
import { OverviewView } from "./views/overview.jsx";
import { AnomaliesView } from "./views/anomalies.jsx";
import { PatternsView } from "./views/patterns.jsx";
import { CampaignsView } from "./views/campaigns.jsx";
import { ThreatsView } from "./views/threats.jsx";
import { DestinationsView } from "./views/destinations.jsx";
import { GraphView } from "./views/graph.jsx";
import { MapView } from "./views/map.jsx";
import { VectorDbView } from "./views/vdb.jsx";
import { DataView } from "./views/data.jsx";
import { SettingsView } from "./views/settings.jsx";
import { startupToast, STORAGE_HELP, storagePill } from "./triage.js";
import { UNSAVED_SETTINGS, pendingFields } from "./settingsform.js";
import { busyError, FINISHING, lateCancelText, QUICK_CALLS } from "./busy.js";

export const Ctx = createContext(null);

const TABS = [
  ["overview", "Overview"], ["anomalies", "Anomalies"], ["patterns", "Patterns"], ["campaigns", "Campaigns"], ["threats", "Threat IPs"], ["destinations", "Destinations"],
  ["graph", "Network graph"], ["map", "Embedding map"],
  ["vdb", "Vector DB"], ["data", "Data & baseline"], ["settings", "Settings"],
];

// the tabs the page has (a navigation to a tab not built yet is not offered: its ctx function is null)
const HAS_TAB = new Set(TABS.map(([k]) => k));
// the Network graph's "source IPs" scope takes at most this many (spec 2.9: the first ones by the list's order)
export const GRAPH_ENTITIES_MAX = 50;

const OP_LABEL = {
  loadSplunk: "Running Splunk search", loadFiles: "Reading files", buildBaseline: "Building baseline",
  detect: "Detecting anomalies", tune: "Tuning thresholds", graph: "Laying out graph", embeddingMap: "Projecting embeddings",
  importBundle: "Importing baseline", exportBundle: "Exporting baseline",
  acceptAsNormal: "Adding the session to the baseline", undoAccept: "Removing the session from the baseline",
  clear: "Clearing local data",
};

// Marks `ref` with the call `name` while it runs ({name, done: a promise resolved once it has ended}); returns its end.
function mark(ref, name) {
  let ended;
  const m = { name, done: new Promise((r) => { ended = r; }) };
  ref.current = m;
  return () => { if (ref.current === m) ref.current = null; ended(); };
}

export function App({ engine, env }) {
  const [status, setStatus] = useState(null);
  const [run, setRun] = useState(null);
  // analyst dispositions ({entries: {session_id: {label, ...}}, accepted: [session ids accepted as normal]})
  const [dispositions, setDispositions] = useState({ entries: {}, accepted: [] });
  const [tab, setTab] = useState(() => (location.hash.slice(1) && TABS.some(([k]) => k === location.hash.slice(1)) ? location.hash.slice(1) : null));
  const [op, setOp] = useState(null); // {name, done, total, phase}
  // the long operation runOp runs, while it runs (its call and the refresh after it): {name, done}
  const running = useRef(null);
  // the page's call the engine runs, while it runs, when it is not a quick one (busy.js QUICK_CALLS): runOp's own, or one
  // made outside runOp (a settings save, the run's export, the last run read again), which shows no box: {name, done}
  const inEngine = useRef(null);
  const [toasts, setToasts] = useState([]);
  const [theme, setThemeState] = useState(() => {
    let t = null;
    try { t = localStorage.getItem("fortiprint:theme"); } catch { /* storage blocked */ }
    t = t || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.querySelector(".fp-root")?.setAttribute("data-theme", t); // before the first render reads CSS vars
    return t;
  });
  // charts read CSS custom properties while rendering, so flip the attribute first
  const setTheme = useCallback((t) => { document.querySelector(".fp-root")?.setAttribute("data-theme", t); setThemeState(t); }, []);
  // what a view opens with, set by another view's navigation (ctx show* functions); the target view reads its field once and
  // clears it: session (Anomalies' panel), graphEntity (the Network graph: a source IP, or {entities, more, from} for a list),
  // anomaliesFilter (Anomalies: {pattern} or {campaign} chip), pattern (Patterns' drill-down), source (Threat IPs' panel),
  // threatsFilter (Threat IPs: {pattern} or {campaign} chip), campaign (Campaigns: the campaign shown), destFilter
  // (Destinations' filter text)
  const [focus, setFocus] = useState({ session: null, graphEntity: null, anomaliesFilter: null, pattern: null, source: null, threatsFilter: null,
                                       campaign: null, destFilter: null });
  const logs = useRef([]);
  // forms' unsaved edits kept between visits of their tab (drafts.js): data, the Data tab's ranges, source IPs and learn
  // box; settings, the Settings page's fields
  const drafts = useRef({});

  const toast = useCallback((message, level = "info", ms = null) => {
    const id = Math.random();
    setToasts((t) => [...t.slice(-1), { id, message, level }]);
    // A toast already pushed out by newer ones must not re-render the app when its timer ends:
    // returning the same array keeps Preact from re-rendering (and charts from resetting their tooltips).
    setTimeout(() => setToasts((t) => (t.some((x) => x.id === id) ? t.filter((x) => x.id !== id) : t)), ms ?? (level === "error" ? 9000 : level === "warn" ? 6000 : 3000));
  }, []);

  useEffect(() => { try { localStorage.setItem("fortiprint:theme", theme); } catch { /* storage blocked */ } }, [theme]);

  useEffect(() => {
    // engine.on hands this first listener the log events from before the UI rendered, all at once: they become one
    // toast, a line each (startupToast), as the stack keeps only two; later warnings are toasted one by one
    let early = [];
    const off = engine.on((ev) => {
      // the progress of the operation runOp shows (none other reports any): it never makes a box runOp would not take away
      // final: the operation is in its last step, which Cancel no longer stops (src/worker/host.js lastStep)
      if (ev.type === "progress") {
        if (ev.final && running.current?.name === ev.op) running.current.final = true;
        setOp((o) => (o ? { ...o, done: ev.done, total: ev.total, phase: ev.phase, final: o.final || !!ev.final } : o));
      }
      // the engine took over another tab's settings (during any call, also one the page does not follow with a refresh), or
      // another tab changed the data: the page shows what the engine now uses, and disables what it now refuses
      if (ev.type === "status" && ev.patch && typeof ev.patch === "object") setStatus((s) => (s ? { ...s, ...ev.patch } : s));
      if (ev.type === "log") {
        logs.current = [...logs.current.slice(-200), ev];
        if (early) early.push(ev);
        else if (ev.level === "warn" || ev.level === "error") toast(ev.message, ev.level);
      }
    });
    const start = startupToast(early);
    early = null;
    // longer than one warning's toast: time to read each line
    if (start) toast(start.message, start.level, Math.min(30000, (start.level === "error" ? 9000 : 6000) * start.lines));
    return off;
  }, [engine]);

  // the engine as the page calls it (ctx.engine): every long call is known while the engine runs it (inEngine), so that runOp,
  // refuseBusy and idle count it as they count runOp's operations; and the page sends them one at a time, as the engine runs
  // them. What the user asks for meanwhile is refused before it gets here (runOp, refuseBusy); a call that follows one of
  // those without a word (the read of the run after a save, when a view's layout that waited for the save started first)
  // waits here for the running one to end, where the engine would refuse it ("busy with ...")
  const pageEngine = useMemo(() => ({
    get mode() { return engine.mode; },
    on: (fn) => engine.on(fn),
    cancel: () => engine.cancel(),
    async call(method, args, transfer) {
      if (QUICK_CALLS.has(method)) return engine.call(method, args, transfer);
      while (inEngine.current) await inEngine.current.done;
      const end = mark(inEngine, method);
      try { return await engine.call(method, args, transfer); } finally { end(); }
    },
  }), [engine]);

  const refreshDispositions = useCallback(async () => {
    const d = await pageEngine.call("dispositions");
    setDispositions(d);
    return d;
  }, [pageEngine]);

  const refresh = useCallback(async () => {
    const st = await pageEngine.call("status");
    setStatus(st);
    setRun(st.run ? await pageEngine.call("getRun") : null);
    await refreshDispositions();
    return st;
  }, [pageEngine]);

  useEffect(() => {
    refresh().then((st) => { if (!tab) setTab(st.baseline.sessions ? (st.run ? "overview" : "data") : "data"); },
      (e) => toast(`Engine failed to start: ${e.message}`, "error"));
  }, []);

  useEffect(() => { if (tab) history.replaceState(null, "", `#${tab}`); }, [tab]);

  // the long operation running: runOp's (until its refresh has ended), else the page's long call the engine runs ({name, done},
  // final once runOp's operation is in its last step), or null
  const busyMark = useCallback(() => running.current || inEngine.current || null, []);
  // its name, or null
  const busyNow = useCallback(() => busyMark()?.name ?? null, []);
  // the refusal of what is asked for while it runs (null when none runs): it offers Cancel until runOp's operation is in its
  // last step (final), which Cancel no longer stops
  const refusal = useCallback(() => { const m = busyMark(); return m ? busyError(m.name, !!m.final) : null; }, []);

  /**
   * Run a long engine operation with the progress panel + error toast. One at a time, as the engine runs them (busy.js):
   * another asked for while one runs (runOp's, or a long call made outside it) is refused here, not sent, and the running one
   * keeps its progress box and Cancel. The refusal (a BusyError) is toasted, unless quiet, or waits: a view's own operation,
   * which waits for the running one (components.jsx useViewOp) and is then asked again.
   */
  const runOp = useCallback(async (name, args = {}, { refreshAfter = true, quiet = false, waits = false } = {}) => {
    const busy = refusal();
    if (busy) {
      if (!quiet && !waits) toast(busy.message, "warn");
      throw busy;
    }
    const end = mark(running, name), m = running.current;
    setOp({ name, done: 0, total: 0, phase: "", final: false });
    try {
      const r = await pageEngine.call(name, args);
      // the engine has ended it: the refresh, which the box waits for, is not cancelled; a Cancel pressed while it ran came too late
      m.final = true;
      setOp((o) => (o ? { ...o, final: true } : o));
      if (m.cancelled) toast(lateCancelText(name), "warn");
      if (refreshAfter) await refresh();
      return r;
    } catch (e) {
      if (e.name === "AbortError") toast("Cancelled", "warn");
      else if (!quiet) toast(e.message, "error");
      throw e;
    } finally {
      setOp(null);
      end();
    }
  }, [pageEngine, refresh]);
  // an action that calls the engine outside runOp (a settings save, the run's export) asked for while an operation runs: the
  // engine would refuse it, so it is refused here as runOp refuses (true), before anything is sent
  const refuseBusy = useCallback(() => {
    const busy = refusal();
    if (!busy) return false;
    toast(busy.message, "warn");
    return true;
  }, []);
  // resolves once no long operation runs (at once when none does)
  const idle = useCallback(async () => { for (let m; (m = running.current || inEngine.current);) await m.done; }, []);

  const openSession = useCallback((sid) => { setFocus((f) => ({ ...f, session: sid })); setTab("anomalies"); }, []);
  // a source IP, or a list of them (at most GRAPH_ENTITIES_MAX, the first by the list's order; from: the view that asked)
  const showGraph = useCallback((entity, { from = null } = {}) => {
    const list = Array.isArray(entity) ? [...new Set(entity.filter((x) => typeof x === "string" && x))] : null;
    const graphEntity = list ? { entities: list.slice(0, GRAPH_ENTITIES_MAX), more: Math.max(0, list.length - GRAPH_ENTITIES_MAX), from } : entity;
    setFocus((f) => ({ ...f, graphEntity }));
    setTab("graph");
  }, []);
  const go = (key, field) => (HAS_TAB.has(key) ? (value) => { setFocus((f) => ({ ...f, [field]: value })); setTab(key); } : null);
  // spec 2.1's navigation: null while the target tab is not built
  const nav = useMemo(() => ({
    showPattern: go("patterns", "pattern"), showSource: go("threats", "source"), showCampaign: go("campaigns", "campaign"),
    showDestinations: go("destinations", "destFilter"),
    // Anomalies with a chip ({pattern: key} or {campaign: id}), Threat IPs with a chip ({pattern: key} or {campaign: id})
    showAnomalies: go("anomalies", "anomaliesFilter"), showThreats: go("threats", "threatsFilter"),
  }), []);

  // setStatus: a save shows the status its call returned at once (the form it filled then follows the saved values)
  // engine: the page's (pageEngine); busyNow(): the name of the long operation running (runOp's or a long call), or null
  const ctx = { engine: pageEngine, env, status, setStatus, run, dispositions, refresh, refreshDispositions, runOp, busyNow, refuseBusy, idle, toast,
    openSession, showGraph, ...nav, focus, setFocus, setTab, logs, theme, drafts };
  const anomalies = run?.anomalies?.length || 0;
  // another tab of the page shown while the Settings page's kept draft has edits not saved: the Settings tab is marked. They
  // are counted as Save counts them, against the saved values as they stand now (settingsform.js pendingFields, which brings
  // the kept draft up to them first): an edit Save would send or refuse; not one of a field the chosen data source hides,
  // nor a value another browser tab saved since.
  const kept = tab !== "settings" && status ? drafts.current.settings : null;
  const unsavedSettings = !!kept && pendingFields(kept, status).length > 0;

  return (
    <Ctx.Provider value={ctx}>
      <header class="fp-header">
        <div class="fp-brand">FortiPrint<small>post-activation behaviour fingerprinting · FortiGate traffic</small></div>
        <div class="fp-pills">
          {status && <>
            <span class={`fp-pill ${status.persistent ? "" : "warn"}`} title="Where the vector database lives">store <b>{status.persistent ? "IndexedDB" : "memory only"}</b></span>
            {!window.isSecureContext && <span class="fp-pill warn" title="Splunk Web is served over plain HTTP: the browser may evict IndexedDB data under storage pressure. Export the baseline (.fpvdb) as a backup.">HTTP · storage best-effort</span>}
            <span class="fp-pill" title="Engine thread">engine <b>{engine.mode === "worker" ? "Web Worker" : "page thread"}</b></span>
            <span class="fp-pill">baseline <b>{fmtNum(status.baseline.sessions)}</b> sessions · <b>{fmtNum(status.baseline.hosts)}</b> source IPs</span>
            {status.run && <span class="fp-pill">last run <b>{fmtWhen(status.run.at)}</b></span>}
            {/* navigator.storage.estimate(): the whole site in this browser profile, every Splunk user's data, not only this user's */}
            {status.storage && <span class="fp-pill" title={STORAGE_HELP}>{storagePill(status.storage.usage)}</span>}
          </>}
        </div>
        {/* kept together at the right: on a narrower screen the pills wrap, not the links */}
        <div class="fp-hactions">
          <button class="fp-iconbtn" type="button" title="Toggle light/dark" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "☀" : "☾"}</button>
          {env.inSplunk && !window.FORTIPRINT_MANUAL && <a class="fp-iconbtn" href={`${env.root}/${env.locale}/app/${env.app}/search`} title="Splunk search in this app">Search ↗</a>}
          {env.inSplunk && <a class="fp-iconbtn" href={`${env.root}/${env.locale}/app/launcher/home`} title="Back to Splunk">Splunk ↗</a>}
        </div>
      </header>
      <nav class="fp-tabs" role="tablist">
        {TABS.map(([k, label]) => (
          <button key={k} class="fp-tab" role="tab" type="button" aria-selected={tab === k ? "true" : "false"} onClick={() => setTab(k)}
                  title={k === "settings" && unsavedSettings ? UNSAVED_SETTINGS : undefined}>
            {label}{k === "anomalies" && anomalies ? <span class="count">{anomalies}</span> : null}
            {k === "settings" && unsavedSettings ? <span class="fp-tabdot"><span class="fp-sr"> (unsaved changes)</span></span> : null}
          </button>
        ))}
      </nav>
      <main class="fp-main">
        {!status ? <div class="fp-empty">Starting engine…</div> : (
          <>
            {tab === "overview" && <OverviewView />}
            {tab === "anomalies" && <AnomaliesView />}
            {tab === "patterns" && <PatternsView />}
            {tab === "campaigns" && <CampaignsView />}
            {tab === "threats" && <ThreatsView />}
            {tab === "destinations" && <DestinationsView />}
            {tab === "graph" && <GraphView />}
            {tab === "map" && <MapView />}
            {tab === "vdb" && <VectorDbView />}
            {tab === "data" && <DataView />}
            {tab === "settings" && <SettingsView />}
          </>
        )}
      </main>
      {op && (
        <div class="fp-progress" role="status" aria-live="polite">
          <div class="fp-row" style={{ justifyContent: "space-between" }}>
            <b>{OP_LABEL[op.name] || op.name}</b>
            {/* once the operation is in its last step, Cancel no longer stops it: the box says so in its place (busy.js FINISHING) */}
            {op.final ? <span class="fp-small fp-muted">{FINISHING}</span> : (
              <button class="fp-btn sm" type="button" onClick={() => { if (running.current) running.current.cancelled = true; engine.cancel(); }}>Cancel</button>
            )}
          </div>
          <div class={`track ${op.total ? "" : "indeterminate"}`}><i style={{ width: op.total ? `${Math.min(100, (100 * op.done) / op.total)}%` : "30%" }} /></div>
          <div class="fp-small fp-muted">{op.phase}{op.total ? ` · ${fmtNum(op.done)} / ${fmtNum(op.total)}` : ""}</div>
        </div>
      )}
      <div class="fp-toasts">{toasts.map((t) => <div key={t.id} class={`fp-toast ${t.level}`} role="alert">{t.message}</div>)}</div>
    </Ctx.Provider>
  );
}
