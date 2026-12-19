import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Tile, Empty, DataTable, Seg, TypeBadges } from "../components.jsx";
import { Chart, timelineOption, histogramOption, rankedBarsOption, heatmapOption } from "../charts.jsx";
import { fmtNum, fmtScore, fmtTime, fmtWhen } from "../format.js";

export const SIGNAL_LABEL = {
  new_host: "new host", novel_service: "novel service", novel_internal_peer: "novel internal peer",
  novel_internal_subnet: "novel subnet", rare_external_peer: "rare external peer", machine_speed_fanout: "machine-speed fan-out",
  periodic_beacon: "periodic beacon", horizontal_sweep: "horizontal sweep", vertical_scan: "vertical port scan",
  lateral_admin_fanout: "lateral admin fan-out", high_deny_ratio: "high deny ratio", large_upload: "large upload",
};
export const sigLabel = (k) => SIGNAL_LABEL[k] || k.replace(/_/g, " ");

export function OverviewView() {
  const { status, run, openSession, showGraph, setTab } = useContext(Ctx);
  const [hostMetric, setHostMetric] = useState("anomalies");
  const [showTable, setShowTable] = useState(false);

  const derived = useMemo(() => {
    if (!run) return null;
    const byHost = new Map();
    for (const r of run.results) {
      let h = byHost.get(r.entity);
      if (!h) { h = { entity: r.entity, sessions: 0, anomalies: 0, risk: 0, minNn: 1 }; byHost.set(r.entity, h); }
      h.sessions++;
      if (r.types.length) { h.anomalies++; h.risk = Math.max(h.risk, r.risk || 0); }
      h.minNn = Math.min(h.minNn, r.nn_score);
    }
    const hosts = [...byHost.values()];
    // host x signal heatmap over hosts with anomalies (top 15 by risk)
    const hot = hosts.filter((h) => h.anomalies).sort((a, b) => b.risk - a.risk || b.anomalies - a.anomalies).slice(0, 15);
    const hotSet = new Set(hot.map((h) => h.entity));
    const kindCount = new Map();
    const cellMap = new Map();
    for (const r of run.results) {
      if (!hotSet.has(r.entity) || !r.types.length) continue;
      for (const k of new Set(r.signals)) {
        if (k === "new_host") continue;
        kindCount.set(k, (kindCount.get(k) || 0) + 1);
        const key = `${r.entity}|${k}`;
        cellMap.set(key, (cellMap.get(key) || 0) + 1);
      }
    }
    const kinds = [...kindCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k]) => k);
    const hostNames = hot.map((h) => h.entity);
    const cells = [];
    hostNames.forEach((h, x) => kinds.forEach((k, y) => { const c = cellMap.get(`${h}|${k}`); if (c) cells.push([x, y, c]); }));
    const clusters = new Map();
    for (const a of run.anomalies) if (a.cluster) {
      if (!clusters.has(a.cluster.id)) clusters.set(a.cluster.id, { ...a.cluster, sessions: [] });
      clusters.get(a.cluster.id).sessions.push(a.session_id);
    }
    return { hosts, heat: { hosts: hostNames, kinds: kinds.map(sigLabel), cells }, clusters: [...clusters.values()] };
  }, [run]);

  if (!status.baseline.sessions) {
    return <Empty title="No baseline yet">Start on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>: pull a week of FortiGate traffic from Splunk (or drop log files) and build the baseline. Everything runs in this browser tab.</Empty>;
  }
  if (!run) {
    return <Empty title="No detection run yet">The baseline holds {fmtNum(status.baseline.sessions)} sessions. Go to <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button> and analyse recent traffic.</Empty>;
  }
  const s = status.run;
  const topHosts = [...derived.hosts].filter((h) => (hostMetric === "anomalies" ? h.anomalies : h.risk))
    .sort((a, b) => (hostMetric === "anomalies" ? b.anomalies - a.anomalies || b.risk - a.risk : b.risk - a.risk || b.anomalies - a.anomalies)).slice(0, 12);

  return (
    <div>
      {s.warnings?.map((w) => <p key={w} class="fp-warntext fp-small" role="status" style={{ margin: "0 0 10px" }}>{w}</p>)}
      {s.sourceIps?.length > 0 && <p class="fp-muted fp-small" style={{ margin: "0 0 10px" }}>
        This run analysed only source IP{s.sourceIps.length > 1 ? "s" : ""} {s.sourceIps.length > 5 ? `${s.sourceIps.slice(0, 5).join(", ")} and ${s.sourceIps.length - 5} more` : s.sourceIps.join(", ")}.
        CLUSTER only groups sessions from {status.cfg.cluster_min_hosts} or more of the hosts searched.</p>}
      <div class="fp-tiles">
        <Tile label="Sessions analysed" value={fmtNum(s.sessions)} note={`${fmtWhen(s.at)}${s.source?.rescored ? " · re-scored" : ""}`} />
        <Tile label="Anomalous sessions" value={fmtNum(s.anomalies)} note={`${s.sessions ? ((100 * s.anomalies) / s.sessions).toFixed(1) : 0}% of sessions`} />
        <Tile label="OUTLIER" value={fmtNum(s.outliers)} note={`NN similarity < ${s.thresholds.outlier}`} />
        <Tile label="CLUSTER groups" value={fmtNum(s.clusters)} note={`≥ ${status.cfg.cluster_min_hosts} hosts at ≥ ${s.thresholds.cluster}`} />
        <Tile label="Hosts affected" value={fmtNum(s.hosts)} note={`of ${fmtNum(derived.hosts.length)} active`} />
        <Tile label="Baseline" value={fmtNum(status.baseline.sessions)} note={`${fmtNum(status.baseline.hosts)} host profiles${s.learned ? ` · +${s.learned} learned` : ""}`} />
      </div>

      <div class="fp-grid cols-2">
        <Card title="Sessions over time" sub="Each mark is one session (first 15 minutes after the host went active), placed by how similar it is to its nearest baseline session. Click a mark to open it."
              actions={<><Seg value={showTable ? "table" : "chart"} options={[["chart", "Chart"], ["table", "Table"]]} onChange={(v) => setShowTable(v === "table")} /></>}>
          {showTable ? (
            <DataTable maxHeight={300} rows={run.results} onRowClick={(r) => openSession(r.session_id)} initialSort={{ key: "nn_score", dir: "asc" }} columns={[
              { key: "start", label: "Start", render: (r) => fmtTime(r.start) },
              { key: "entity", label: "Host", render: (r) => <span class="fp-mono">{r.entity}</span> },
              { key: "nn_score", label: "NN sim.", num: true, render: (r) => fmtScore(r.nn_score) },
              { key: "types", label: "Result", render: (r) => <TypeBadges types={r.types} />, sort: (r) => r.types.length },
            ]} />
          ) : (
            <Chart height={300} label="Scatter of session similarity over time" option={timelineOption({ results: run.results, thresholds: s.thresholds })}
                   onClick={(p) => p.data?.session_id && openSession(p.data.session_id)} />
          )}
        </Card>
        <Card title="Similarity to the baseline" sub="Nearest-neighbour cosine similarity of every analysed session. The long left tail is what OUTLIER detection looks at.">
          <Chart height={300} label="Histogram of nearest-neighbour similarity" option={histogramOption({ hist: run.score_hist, thresholds: { outlier: s.thresholds.outlier }, logY: true })} />
        </Card>
      </div>

      <div class="fp-grid cols-2" style={{ marginTop: "14px" }}>
        <Card title="Hosts to look at" sub="Click a bar to open the host in the network graph."
              actions={<Seg value={hostMetric} options={[["anomalies", "By anomalies"], ["risk", "By max risk"]]} onChange={setHostMetric} />}>
          {topHosts.length ? (
            <Chart height={Math.max(160, 26 * topHosts.length + 40)} label="Hosts ranked"
                   option={rankedBarsOption({ items: topHosts.map((h) => ({ label: h.entity, id: h.entity, value: hostMetric === "anomalies" ? h.anomalies : h.risk })),
                                              valueName: hostMetric === "anomalies" ? "anomalous sessions" : "max risk score" })}
                   onClick={(p) => p.name && showGraph(p.name)} />
          ) : <div class="fp-muted">No anomalous hosts in this run.</div>}
        </Card>
        <Card title="What made them stand out" sub="Key signals in anomalous sessions, per host (sessions with the signal).">
          {derived.heat.cells.length ? (
            <Chart height={Math.max(220, 26 * derived.heat.kinds.length + 120)} label="Heatmap of key signals by host" option={heatmapOption(derived.heat)}
                   onClick={(p) => p.value && showGraph(derived.heat.hosts[p.value[0]])} />
          ) : <div class="fp-muted">No key signals among anomalies.</div>}
        </Card>
      </div>

      {derived.clusters.length > 0 && (
        <Card title="CLUSTER groups" sub="Near-identical sessions from different hosts - typical of automation, worms or one operator replaying the same playbook." style={{ marginTop: "14px" }}>
          <DataTable rowKey={(c) => c.id} rows={derived.clusters} maxHeight={260} onRowClick={(c) => openSession(c.sessions[0])} columns={[
            { key: "id", label: "Cluster" },
            { key: "hosts", label: "Hosts", render: (c) => <span class="fp-mono">{c.hosts.join(", ")}</span>, sort: (c) => c.hosts.length },
            { key: "size", label: "Sessions", num: true },
            { key: "min_similarity", label: "Similarity", num: true, render: (c) => `${c.min_similarity} – ${c.max_similarity}` },
          ]} />
        </Card>
      )}
    </div>
  );
}
