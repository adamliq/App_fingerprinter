// 2-D map of the vector space: PCA (instant) or UMAP seeded with exact kNN
// from the vector database. Baseline sessions give context; the last run's
// sessions are drawn on top by type.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, Seg, DataTable, TypeBadges, SessionPanel, analystActions } from "../components.jsx";
import { Chart, mapOption } from "../charts.jsx";
import { fmtNum, fmtScore, fmtTime } from "../format.js";
import { futureText } from "../triage.js";

let cache = null; // survives tab switches: {key, params, data}

export function MapView() {
  const { engine, env, status, run, runOp, toast, openSession, showGraph, setTab, theme, dispositions, refreshDispositions } = useContext(Ctx);
  const key = `${status.baseline.sessions}|${status.baseline.built_at || status.baseline.imported_at || ""}|${run?.at || ""}`;
  const [method, setMethod] = useState(cache?.params.method || "pca");
  const [maxBaseline, setMaxBaseline] = useState(cache?.params.maxBaseline || 3000);
  const [k, setK] = useState(cache?.params.k || 15);
  const [data, setData] = useState(cache?.key === key ? cache.data : null);
  const [picked, setPicked] = useState([]);
  const [detail, setDetail] = useState(null);

  const compute = async (m = method) => {
    try {
      const d = await runOp("embeddingMap", { method: m, maxBaseline, maxLive: 6000, k }, { refreshAfter: false });
      cache = { key, params: { method: m, maxBaseline, k }, data: d };
      setData(d); setPicked([]);
    } catch { /* toast shown */ }
  };
  useEffect(() => { if (!data && status.baseline.sessions >= 3) compute(); }, [key]);

  const option = useMemo(() => (data ? mapOption({ points: data.points, method: data.method }) : null), [data, theme]);

  const showDetail = async (sid) => {
    try { setDetail(await engine.call("sessionDetail", { sessionId: sid })); } catch (e) { toast(e.message, "error"); }
  };

  const actions = analystActions({ engine, runOp, toast, refreshDispositions, onChanged: () => detail && showDetail(detail.doc.session_id) });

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
        <div class="fp-row" style={{ marginBottom: "8px" }}>
          <label class="fp-check">baseline sample <input class="fp-input" type="number" min="100" max="50000" step="100" value={maxBaseline} style={{ width: "86px" }} onChange={(e) => setMaxBaseline(Number(e.target.value) || 3000)} /></label>
          {method === "umap" && <label class="fp-check">neighbours <input class="fp-input" type="number" min="3" max="100" value={k} style={{ width: "60px" }} onChange={(e) => setK(Number(e.target.value) || 15)} /></label>}
          <button class="fp-btn sm" type="button" onClick={() => compute()}>Recompute</button>
          {data && <span class="fp-small fp-muted">baseline {fmtNum(data.sampled.baseline[0])} of {fmtNum(data.sampled.baseline[1])} · live {fmtNum(data.sampled.live[0])} of {fmtNum(data.sampled.live[1])}</span>}
        </div>
        {option ? <Chart height={560} option={option} label="Scatter plot of session embeddings" onBrush={onBrush} brushTools
                         onClick={(p) => { const pt = data.points[p.value?.[2]]; if (pt) showDetail(pt.session_id); }} />
          : <div class="fp-empty" style={{ height: "560px" }}>Projecting…</div>}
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
