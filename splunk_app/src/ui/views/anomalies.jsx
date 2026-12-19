import { useContext, useMemo, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Seg, TypeBadges, Verdict, Risk, SessionPanel } from "../components.jsx";
import { fmtScore, fmtTime, fmtNum, download } from "../format.js";
import { sigLabel } from "./overview.jsx";

export function AnomaliesView() {
  const { engine, env, run, status, focus, setFocus, toast, showGraph, setTab } = useContext(Ctx);
  const [scope, setScope] = useState("anomalies");
  const [type, setType] = useState("all");
  const [q, setQ] = useState("");
  const [minRisk, setMinRisk] = useState(0);
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const selected = focus.session;

  useEffect(() => {
    if (!selected) { setDetail(null); return; }
    let alive = true;
    setLoading(true);
    engine.call("sessionDetail", { sessionId: selected })
      .then((d) => alive && setDetail(d), (e) => { if (alive) { setDetail(null); toast(e.message, "error"); } })
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [selected, run?.at]);

  const rows = useMemo(() => {
    if (!run) return [];
    const anomalyById = new Map(run.anomalies.map((a) => [a.session_id, a]));
    const base = scope === "anomalies" ? run.anomalies : run.results.map((r) => anomalyById.get(r.session_id) || r);
    const needle = q.trim().toLowerCase();
    return base.filter((r) => (type === "all" || r.types.includes(type))
      && ((r.analysis?.risk_score ?? r.risk ?? 0) >= minRisk)
      && (!needle || r.entity.toLowerCase().includes(needle) || r.session_id.toLowerCase().includes(needle)
          || (r.signals || []).some((sg) => (typeof sg === "string" ? sg : `${sg.kind} ${sg.text}`).toLowerCase().includes(needle))));
  }, [run, scope, type, q, minRisk]);

  if (!run) return <Empty title="No detection run yet">Analyse recent traffic on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;

  const exportRun = async (format) => {
    const r = await engine.call("exportRun", { format });
    download(`fortiprint-run-${new Date(run.at).toISOString().slice(0, 16).replace(/[:T]/g, "")}.${format}`, r.text, r.mime);
  };

  const columns = [
    { key: "risk", label: "Risk", num: true, sort: (r) => r.analysis?.risk_score ?? r.risk ?? 0, render: (r) => <Risk score={r.analysis?.risk_score ?? r.risk ?? 0} /> },
    { key: "verdict", label: "Verdict", sort: (r) => r.analysis?.risk_score ?? -1, render: (r) => (r.analysis ? <Verdict verdict={r.analysis.verdict} /> : <span class="fp-muted">–</span>) },
    { key: "types", label: "Type", sort: (r) => r.types.join(","), render: (r) => <TypeBadges types={r.types} /> },
    { key: "entity", label: "Host", render: (r) => <span class="fp-mono">{r.entity}</span> },
    { key: "start", label: "Start (UTC)", render: (r) => fmtTime(r.start) },
    { key: "nn_score", label: "NN sim.", num: true, render: (r) => fmtScore(r.nn_score) },
    { key: "signals", label: "Top signal", sort: (r) => (r.signals || []).length, render: (r) => {
      const sg = (r.signals || []).map((x) => (typeof x === "string" ? { kind: x } : x)).filter((x) => x.kind !== "new_host")
        .sort((a, b) => (b.severity || 0) - (a.severity || 0));
      return sg.length ? <span title={sg.map((x) => x.text || sigLabel(x.kind)).join("\n")}>{sigLabel(sg[0].kind)}{sg.length > 1 ? <span class="fp-muted"> +{sg.length - 1}</span> : ""}</span> : <span class="fp-muted">–</span>;
    } },
  ];

  return (
    <div class="fp-grid split">
      <Card title={scope === "anomalies" ? `Anomalies (${fmtNum(rows.length)})` : `Sessions (${fmtNum(rows.length)})`}
            sub="Sorted by heuristic risk. The verdict is a first-pass triage computed in your browser from the key signals; copy the LLM prompt from a session for a second opinion."
            actions={<>
              <button class="fp-btn sm" type="button" onClick={() => exportRun("csv")}>Export CSV</button>
              <button class="fp-btn sm" type="button" onClick={() => exportRun("json")}>Export JSON</button>
            </>}>
        <div class="fp-row" style={{ marginBottom: "10px" }}>
          <Seg value={scope} options={[["anomalies", "Anomalies"], ["all", "All sessions"]]} onChange={setScope} />
          <Seg value={type} options={[["all", "Any type"], ["OUTLIER", "OUTLIER"], ["CLUSTER", "CLUSTER"]]} onChange={setType} />
          <input class="fp-input" type="search" placeholder="Filter host, session or signal" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 160px" }} aria-label="Filter" />
          <label class="fp-check">risk ≥ <input class="fp-input" type="number" min="0" max="10" value={minRisk} style={{ width: "56px" }} onInput={(e) => setMinRisk(Number(e.target.value) || 0)} /></label>
        </div>
        <DataTable rows={rows} columns={columns} selectedKey={selected} maxHeight={640}
                   onRowClick={(r) => setFocus((f) => ({ ...f, session: r.session_id }))} />
        <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
          Thresholds for this run: OUTLIER &lt; {run.thresholds.outlier}, CLUSTER ≥ {run.thresholds.cluster}
          {(run.thresholds.outlier !== status.cfg.outlier_threshold || run.thresholds.cluster !== status.cfg.cluster_threshold) && " - the configured thresholds have changed since; re-score the run on Data & baseline."}
        </p>
      </Card>
      {/* stuck below the 42 px tab bar; 112 = 52 + .fp-main's 60 px bottom padding, which the grid cannot pass */}
      <Card style={{ position: "sticky", top: "52px", maxHeight: "calc(100vh - 112px)", overflow: "auto" }}>
        {loading && !detail ? <div class="fp-muted">Loading…</div> : (
          <SessionPanel detail={detail} env={env} toast={toast} engine={engine} onShowGraph={showGraph}
                        onOpen={(sid) => setFocus((f) => ({ ...f, session: sid }))} />
        )}
      </Card>
    </div>
  );
}
