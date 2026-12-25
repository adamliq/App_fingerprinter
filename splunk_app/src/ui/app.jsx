import { useState, useEffect, useCallback, useRef } from "preact/hooks";
import { createContext } from "preact";
import { fmtNum, fmtWhen, fmtBytes } from "./format.js";
import { OverviewView } from "./views/overview.jsx";
import { AnomaliesView } from "./views/anomalies.jsx";
import { DestinationsView } from "./views/destinations.jsx";
import { GraphView } from "./views/graph.jsx";
import { MapView } from "./views/map.jsx";
import { VectorDbView } from "./views/vdb.jsx";
import { DataView } from "./views/data.jsx";
import { SettingsView } from "./views/settings.jsx";

export const Ctx = createContext(null);

const TABS = [
  ["overview", "Overview"], ["anomalies", "Anomalies"], ["destinations", "Destinations"], ["graph", "Network graph"], ["map", "Embedding map"],
  ["vdb", "Vector DB"], ["data", "Data & baseline"], ["settings", "Settings"],
];

const OP_LABEL = {
  loadSplunk: "Running Splunk search", loadFiles: "Reading files", buildBaseline: "Building baseline",
  detect: "Detecting anomalies", tune: "Tuning thresholds", graph: "Laying out graph", embeddingMap: "Projecting embeddings",
  importBundle: "Importing baseline", exportBundle: "Exporting baseline",
  acceptAsNormal: "Adding the session to the baseline", undoAccept: "Removing the session from the baseline",
};

export function App({ engine, env }) {
  const [status, setStatus] = useState(null);
  const [run, setRun] = useState(null);
  // analyst dispositions ({entries: {session_id: {label, ...}}, accepted: [session ids accepted as normal]})
  const [dispositions, setDispositions] = useState({ entries: {}, accepted: [] });
  const [tab, setTab] = useState(() => (location.hash.slice(1) && TABS.some(([k]) => k === location.hash.slice(1)) ? location.hash.slice(1) : null));
  const [op, setOp] = useState(null); // {name, done, total, phase}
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
  const [focus, setFocus] = useState({ session: null, graphEntity: null });
  const logs = useRef([]);

  const toast = useCallback((message, level = "info") => {
    const id = Math.random();
    setToasts((t) => [...t.slice(-1), { id, message, level }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), level === "error" ? 9000 : level === "warn" ? 6000 : 3000);
  }, []);

  useEffect(() => { try { localStorage.setItem("fortiprint:theme", theme); } catch { /* storage blocked */ } }, [theme]);

  useEffect(() => engine.on((ev) => {
    if (ev.type === "progress") setOp((o) => ({ ...(o || {}), name: o?.name || ev.op, done: ev.done, total: ev.total, phase: ev.phase }));
    if (ev.type === "log") {
      logs.current = [...logs.current.slice(-200), ev];
      if (ev.level === "warn" || ev.level === "error") toast(ev.message, ev.level);
    }
  }), [engine]);

  const refreshDispositions = useCallback(async () => {
    const d = await engine.call("dispositions");
    setDispositions(d);
    return d;
  }, [engine]);

  const refresh = useCallback(async () => {
    const st = await engine.call("status");
    setStatus(st);
    setRun(st.run ? await engine.call("getRun") : null);
    await refreshDispositions();
    return st;
  }, [engine]);

  useEffect(() => {
    refresh().then((st) => { if (!tab) setTab(st.baseline.sessions ? (st.run ? "overview" : "data") : "data"); },
      (e) => toast(`Engine failed to start: ${e.message}`, "error"));
  }, []);

  useEffect(() => { if (tab) history.replaceState(null, "", `#${tab}`); }, [tab]);

  /** Run a long engine operation with the progress panel + error toast. */
  const runOp = useCallback(async (name, args = {}, { refreshAfter = true, quiet = false } = {}) => {
    setOp({ name, done: 0, total: 0, phase: "" });
    try {
      const r = await engine.call(name, args);
      if (refreshAfter) await refresh();
      return r;
    } catch (e) {
      if (e.name === "AbortError") toast("Cancelled", "warn");
      else if (!quiet) toast(e.message, "error");
      throw e;
    } finally {
      setOp(null);
    }
  }, [engine, refresh]);

  const openSession = useCallback((sid) => { setFocus((f) => ({ ...f, session: sid })); setTab("anomalies"); }, []);
  const showGraph = useCallback((entity) => { setFocus((f) => ({ ...f, graphEntity: entity })); setTab("graph"); }, []);

  const ctx = { engine, env, status, run, dispositions, refresh, refreshDispositions, runOp, toast, openSession, showGraph, focus, setFocus, setTab, logs, theme };
  const anomalies = run?.anomalies?.length || 0;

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
            {status.storage && <span class="fp-pill" title="Browser storage used by this origin">{fmtBytes(status.storage.usage)} used</span>}
          </>}
          <button class="fp-iconbtn" type="button" title="Toggle light/dark" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "☀" : "☾"}</button>
          {env.inSplunk && !window.FORTIPRINT_MANUAL && <a class="fp-iconbtn" href={`${env.root}/${env.locale}/app/${env.app}/search`} title="Splunk search in this app">Search ↗</a>}
          {env.inSplunk && <a class="fp-iconbtn" href={`${env.root}/${env.locale}/app/launcher/home`} title="Back to Splunk">Splunk ↗</a>}
        </div>
      </header>
      <nav class="fp-tabs" role="tablist">
        {TABS.map(([k, label]) => (
          <button key={k} class="fp-tab" role="tab" type="button" aria-selected={tab === k ? "true" : "false"} onClick={() => setTab(k)}>
            {label}{k === "anomalies" && anomalies ? <span class="count">{anomalies}</span> : null}
          </button>
        ))}
      </nav>
      <main class="fp-main">
        {!status ? <div class="fp-empty">Starting engine…</div> : (
          <>
            {tab === "overview" && <OverviewView />}
            {tab === "anomalies" && <AnomaliesView />}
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
            <button class="fp-btn sm" type="button" onClick={() => engine.cancel()}>Cancel</button>
          </div>
          <div class={`track ${op.total ? "" : "indeterminate"}`}><i style={{ width: op.total ? `${Math.min(100, (100 * op.done) / op.total)}%` : "30%" }} /></div>
          <div class="fp-small fp-muted">{op.phase}{op.total ? ` · ${fmtNum(op.done)} / ${fmtNum(op.total)}` : ""}</div>
        </div>
      )}
      <div class="fp-toasts">{toasts.map((t) => <div key={t.id} class={`fp-toast ${t.level}`} role="alert">{t.message}</div>)}</div>
    </Ctx.Provider>
  );
}
