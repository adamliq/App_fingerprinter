// 2-D map of the vector space: PCA (instant) or UMAP seeded with exact kNN
// from the vector database. Baseline sessions give context; the last run's
// sessions are drawn on top by type.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, Seg, DataTable, TypeBadges, SessionPanel, analystActions, useViewOp } from "../components.jsx";
import { Chart, mapOption } from "../charts.jsx";
import { fmtNum, fmtScore, fmtTime } from "../format.js";
import { futureText } from "../triage.js";
import { waitingText } from "../busy.js";

let cache = null; // survives tab switches: {key, params, data}

export function MapView() {
  const { engine, env, status, runOp, refuseBusy, busyNow, idle, toast, openSession, showGraph, setTab, theme, dispositions, refreshDispositions } = useContext(Ctx);
  // what the map is drawn from: the baseline (its build or import) and the last run, both as the status names them. The page
  // reads the status first and the run after it: a key with the time of the run itself changed once the run had come, and
  // projected the map a second time when the page was loaded on this tab. A map kept from an earlier visit is shown for the
  // same baseline, run and number of baseline sessions (key)
  const drawing = `${status.baseline.built_at || status.baseline.imported_at || ""}|${status.run?.at || ""}`;
  const key = `${status.baseline.sessions}|${drawing}`;
  const [method, setMethod] = useState(cache?.params.method || "pca");
  // as typed, each keystroke (onInput: a re-render while a field has the focus must not put the older value back)
  const [baselineText, setBaselineText] = useState(String(cache?.params.maxBaseline || 3000));
  const [kText, setKText] = useState(String(cache?.params.k || 15));
  const maxBaseline = Number(baselineText) || 3000, k = Number(kText) || 15;
  const [data, setData] = useState(cache?.key === key ? cache.data : null);
  // the baseline and run the map shown was drawn from (drawing)
  const shownFrom = useRef(cache?.key === key ? drawing : null);
  const [picked, setPicked] = useState([]);
  const [detail, setDetail] = useState(null);

  // the projection, by the engine: while another long operation runs (detection...), it waits for it (useViewOp), and the
  // view says so; it then projects with the sample sizes shown then, unless the baseline was cleared meanwhile (Clear
  // everything): the view then says there is nothing to map, and nothing is asked
  const project = async ({ m }) => {
    if (status.baseline.sessions < 3) return;
    const d = await runOp("embeddingMap", { method: m, maxBaseline, maxLive: 6000, k }, { refreshAfter: false, waits: true });
    cache = { key, params: { method: m, maxBaseline, k }, data: d };
    shownFrom.current = drawing;
    setData(d); setPicked([]);
  };
  const projection = useViewOp(busyNow, idle, project);
  const compute = (m = method) => projection.ask({ m });
  // projected when opened with no map kept for this baseline and run, and again when another run or baseline is stored while
  // it is shown (detection ended: also a map kept from before it, shown meanwhile); not for one baseline session more or less
  // (a session accepted as normal, or its undo)
  useEffect(() => { if (status.baseline.sessions >= 3 && (!data || shownFrom.current !== drawing)) compute(); }, [key]);

  const option = useMemo(() => (data ? mapOption({ points: data.points, method: data.method }) : null), [data, theme]);

  // opening a session reads the stored labels and notes again, those another browser tab saved included (views/anomalies.jsx)
  const showDetail = async (sid) => {
    refreshDispositions().catch(() => {});
    try { setDetail(await engine.call("sessionDetail", { sessionId: sid })); } catch (e) { toast(e.message, "error"); }
  };

  const actions = analystActions({ engine, runOp, refuseBusy, toast, refreshDispositions, onChanged: () => detail && showDetail(detail.doc.session_id) });

  if (status.baseline.sessions < 3) return <Empty title="Nothing to map yet">Build a baseline on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button> first.</Empty>;

  const onBrush = (p) => {
    const sel = p.batch?.[0]?.selected || [];
    const idx = [];
    for (const s of sel) for (const di of s.dataIndex || []) { const row = option.series[s.seriesIndex]?.data?.[di]; if (row) idx.push(row[2]); }
    setPicked(idx.map((i) => data.points[i]));
  };
  const pickedSummary = picked.length ? picked.reduce((m, p) => { const kk = p.kind === "baseline" ? "baseline" : p.types.length ? p.types.join("+") : "normal"; m[kk] = (m[kk] || 0) + 1; return m; }, {}) : null;

  return (
    <div class="fp-grid split">
      <Card title="Embedding map" sub={<>Every dot is one session's fingerprint vector, projected to 2-D. Close dots behave alike. Baseline sessions are grey context; the last run is drawn on top. <b>PCA</b> is a linear projection (fast, faithful to global spread); <b>UMAP</b> keeps local neighbourhoods and uses exact nearest neighbours from the vector database. Use <b>Box select</b> or <b>Lasso</b> above the plot to select a region.</>}
            actions={<>
              <Seg value={method} options={[["pca", "PCA"], ["umap", "UMAP"]]} onChange={(m) => { setMethod(m); compute(m); }} />
            </>}>
        {option && projection.waiting && <p class="fp-small fp-muted" role="status" style={{ margin: "0 0 8px" }}>{waitingText(projection.waiting)}</p>}
        <div class="fp-row" style={{ marginBottom: "8px" }}>
          <label class="fp-check">baseline sample <input class="fp-input" type="number" min="100" max="50000" step="100" value={baselineText} style={{ width: "86px" }} onInput={(e) => setBaselineText(e.target.value)} onBlur={() => setBaselineText(String(maxBaseline))} /></label>
          {method === "umap" && <label class="fp-check">neighbours <input class="fp-input" type="number" min="3" max="100" value={kText} style={{ width: "60px" }} onInput={(e) => setKText(e.target.value)} onBlur={() => setKText(String(k))} /></label>}
          <button class="fp-btn sm" type="button" onClick={() => compute()}>Recompute</button>
          {data && <span class="fp-small fp-muted">baseline {fmtNum(data.sampled.baseline[0])} of {fmtNum(data.sampled.baseline[1])} · live {fmtNum(data.sampled.live[0])} of {fmtNum(data.sampled.live[1])}</span>}
        </div>
        {option ? <Chart height={560} option={option} label="Scatter plot of session embeddings" onBrush={onBrush} brushTools
                         onClick={(p) => { const pt = data.points[p.value?.[2]]; if (pt) showDetail(pt.session_id); }} />
          : <div class="fp-empty" role="status" style={{ height: "560px" }}>{projection.waiting ? waitingText(projection.waiting) : "Projecting…"}</div>}
        {pickedSummary && (
          <div style={{ marginTop: "10px" }}>
            <div class="fp-row fp-small"><b>{fmtNum(picked.length)} selected:</b>{Object.entries(pickedSummary).map(([kk, n]) => <span key={kk} class="fp-pill">{kk} <b>{n}</b></span>)}</div>
            <DataTable rows={picked} maxHeight={240} onRowClick={(r) => showDetail(r.session_id)} selectedKey={detail?.doc?.session_id} columns={[
              { key: "session_id", label: "Session", render: (r) => <span class="fp-mono">{r.session_id}</span> },
              { key: "kind", label: "Set" },
              { key: "types", label: "Result", sort: (r) => r.types.length, render: (r) => (r.kind === "live" ? <TypeBadges types={r.types} /> : "") },
              { key: "nn_score", label: "NN sim.", num: true, render: (r) => fmtScore(r.nn_score) },
            ]} />
          </div>
        )}
      </Card>
      {/* stuck below the 42 px tab bar; 112 = 52 + .fp-main's 60 px bottom padding, which the grid cannot pass */}
      <Card style={{ position: "sticky", top: "52px", maxHeight: "calc(100vh - 112px)", overflow: "auto" }}>
        {detail ? <SessionPanel detail={detail} env={env} toast={toast} engine={engine} onOpen={showDetail} onShowGraph={showGraph} cfg={status.cfg} legacy={!!status.run?.legacy}
                                   dispositions={dispositions} actions={actions} future={futureText(status)} />
          : <div class="fp-empty"><h2>Click a dot</h2>See its fingerprint and nearest baseline sessions here. Live sessions can be opened in the Anomalies view.</div>}
        {detail?.collection === "live" && <div class="fp-row" style={{ marginTop: "10px" }}><button class="fp-btn sm" type="button" onClick={() => openSession(detail.doc.session_id)}>Open in Anomalies</button></div>}
        {detail && <div class="fp-small fp-muted" style={{ marginTop: "8px" }}>Started {fmtTime(detail.doc.start)}</div>}
      </Card>
    </div>
  );
}
