import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Tile, Empty, DataTable, Seg, TypeBadges } from "../components.jsx";
import { Chart, timelineOption, histogramOption, rankedBarsOption, heatmapOption } from "../charts.jsx";
import { fmtNum, fmtScore, fmtTime, fmtWhen, fmtDur } from "../format.js";
import { LEGACY_RUN_BANNER, isLegacyRun, runMarkPhrase, analystValidation, ratePct, outlierTileNote, runCapThreshold, timelineThresholdKeys, sigLabel } from "../triage.js";
import { reasonText, runAge, intelCoverage, coverageWords } from "../triage.js";

const CLUSTER_SUB = "Near-identical sessions from different source IPs: consistent with automation, sanctioned or not (deployment, "
  + "backup, monitoring, or a worm or bot); the operator cannot be determined from firewall logs.";
const VALIDATION_SUB = "Your dispositions for this run's anomalies, stored in this browser. Confirmed rate = true positives ÷ (true "
  + "positives + false positives + expected). Still unknown = (unknown + not reviewed) ÷ anomalies. Expected marks activity that was "
  + "correctly assessed but is authorised, such as an approved scanner.";

/**
 * The Campaigns tile (spec 2.7, WP4): the run's campaigns that are not cluster-only (a cluster-only one is the CLUSTER
 * groups tile's group again), the cluster-only ones in the note, then the campaign history's part (historyNote); "–" and
 * the reason for a run made before 0.5.0.
 */
export function campaignTile(run, history = null) {
  const list = Array.isArray(run?.campaigns?.campaigns) ? run.campaigns.campaigns : null;
  if (!list) return { value: "–", note: reasonText(runAge(run) || "before_050") };
  const clusterOnly = list.filter((c) => c?.cluster_only === true).length;
  return { value: fmtNum(list.length - clusterOnly),
           note: [clusterOnly ? `+${fmtNum(clusterOnly)} cluster only` : "in this run", historyNote(history)].filter(Boolean).join(" · ") };
}

/**
 * The campaign history's part of the Campaigns tile's note (spec 2.7; review WP11-F3): "{k} across {d} days in history"
 * (k: the campaigns across days that the Campaigns tab lists by default, not cluster-only; d: the days held), "history
 * empty", or "history off"; none while it is not read (or a newer version wrote it: the Campaigns tab says so).
 * `history`: the Campaigns RPC's summary `history` ({on, days, campaigns, newer}), or {on: false}.
 */
export function historyNote(history) {
  if (!history || typeof history !== "object") return null;
  if (history.on === false) return "history off";
  if (history.newer || !Number.isFinite(history.campaigns) || !Number.isFinite(history.days)) return null;
  if (!history.days) return "history empty";
  return `${fmtNum(history.campaigns)} across ${fmtNum(history.days)} day${history.days === 1 ? "" : "s"} in history`;
}

/**
 * The Threat intel tile (spec 2.2 tile 7, 2.7): source IPs with a permitted contact to a usable listed address (the run's
 * counts, which tile 7 counts in its default scope: every source IP of the run) and its note; "off" with the way to
 * Settings; "–" and the reason for a run made before 0.5.0.
 */
export function intelTile(run) {
  const age = runAge(run);
  const i = run?.intel;
  if (age === "before_040" || !i || typeof i !== "object") return { value: "–", note: reasonText(age || "before_050"), off: false };
  if (i.status === "off") return { value: "off", note: "threat intel is off", off: true };
  const c = i.counts && typeof i.counts === "object" ? i.counts : {};
  const n = (v) => fmtNum(Number.isFinite(v) ? v : 0);
  const coverage = i.contacts?.status === "ok" ? "whole_load" : "analysed";
  return { value: n(c.sources_permitted), off: false,
           note: [`${n(c.sources_attempted_only)} attempted only`, `${n(c.listed_sources)} listed source IPs`,
             `${n(c.common_addresses)} common addresses not counted`, coverageWords(coverage)].join(" · ") };
}

/** One "Analyst validation" table: first column {name}, then the disposition counts and the two rates. */
function ValidationTable({ name, rows }) {
  return (
    <div>
      <h3>By {name === "Level" ? "assessment level" : name === "Pattern" ? "pattern" : "execution class"}</h3>
      <DataTable rowKey={(r) => r.key ?? "–"} rows={rows} maxHeight={260} columns={[
        { key: "label", label: name },
        { key: "anomalies", label: "Anomalies", num: true },
        { key: "true_positive", label: "True positive", num: true },
        { key: "false_positive", label: "False positive", num: true },
        { key: "expected", label: "Expected", num: true },
        { key: "unknown", label: "Unknown", num: true },
        { key: "not_reviewed", label: "Not reviewed", num: true },
        { key: "confirmed_rate", label: "Confirmed rate", num: true, render: (r) => ratePct(r.confirmed_rate) },
        { key: "still_unknown", label: "Still unknown", num: true, render: (r) => ratePct(r.still_unknown) },
      ]} />
    </div>
  );
}

export function OverviewView() {
  const { engine, status, run, dispositions, openSession, showGraph, showSource, showThreats, setTab } = useContext(Ctx);
  const [hostMetric, setHostMetric] = useState("anomalies");
  const [showTable, setShowTable] = useState(false);
  // the Campaigns tile's history part (spec 2.7): the campaign history read by the Campaigns RPC (its summary) once the
  // Overview shows a run, never at init (spec 3.15.1); "history off" needs no read
  const historyOn = status?.settings?.campaignHistory !== false;
  const [history, setHistory] = useState(null);
  useEffect(() => {
    setHistory(null);
    if (!run || !historyOn) return undefined;
    let alive = true;
    engine.call("campaigns", { scope: "days", summary: true })
      .then((d) => { if (alive) setHistory(d?.history || null); }, () => { if (alive) setHistory(null); }); // (the note leaves it out)
    return () => { alive = false; };
  }, [run?.at, historyOn, status?.cfg]);

  const derived = useMemo(() => {
    if (!run) return null;
    const byHost = new Map();
    for (const r of run.results) {
      let h = byHost.get(r.entity);
      if (!h) { h = { entity: r.entity, sessions: 0, anomalies: 0, score: null, minNn: 1 }; byHost.set(r.entity, h); }
      h.sessions++;
      const score = r.score ?? null; // runs made by an older version have none
      if (r.types.length) { h.anomalies++; if (score !== null) h.score = Math.max(h.score ?? 0, score); }
      h.minNn = Math.min(h.minNn, r.nn_score);
    }
    const hosts = [...byHost.values()];
    // source IP x signal heatmap over source IPs with anomalies (top 15 by attack score)
    const hot = hosts.filter((h) => h.anomalies).sort((a, b) => (b.score ?? -1) - (a.score ?? -1) || b.anomalies - a.anomalies).slice(0, 15);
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
    const evidence = run.cluster_evidence || {};
    return { hosts, heat: { hosts: hostNames, kinds: kinds.map(sigLabel), cells },
             clusters: [...clusters.values()].map((c) => ({ ...c, evidence: Object.hasOwn(evidence, c.id) ? evidence[c.id] : null })) };
  }, [run]);
  const validation = useMemo(() => (run && !isLegacyRun(run) ? analystValidation(run.anomalies, dispositions?.entries) : null),
    [run, dispositions]);

  // data written by a newer version: shown where the older-version banner goes, also before a run
  const future = status.future && <p class="fp-warntext fp-small" role="status" style={{ margin: "0 0 10px" }}>{status.future.text}</p>;
  if (!status.baseline.sessions) {
    return <>{future}<Empty title="No baseline yet">Start on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>: pull a week of FortiGate traffic from Splunk (or drop log files) and build the baseline. Everything runs in this browser tab.</Empty></>;
  }
  if (!run) {
    return <>{future}<Empty title="No detection run yet">The baseline holds {fmtNum(status.baseline.sessions)} sessions. Go to <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button> and analyse recent traffic.</Empty></>;
  }
  const s = status.run;
  const legacy = !!s.legacy || isLegacyRun(run);
  const metric = legacy ? "anomalies" : hostMetric; // older runs have no attack score
  const byScore = (a, b) => (b.score ?? -1) - (a.score ?? -1);
  const topHosts = [...derived.hosts].filter((h) => (metric === "anomalies" ? h.anomalies : h.score))
    .sort((a, b) => (metric === "anomalies" ? b.anomalies - a.anomalies || byScore(a, b) : byScore(a, b) || b.anomalies - a.anomalies)).slice(0, 12);
  const lv = s.levels || { likely: 0, suspected: 0, possible: 0 };
  const lineThresholds = { ...s.thresholds, cap_outlier: runCapThreshold(run) }; // the Sessions over time chart's lines and their key

  return (
    <div>
      {future}
      {legacy && <p class="fp-warntext fp-small" role="status" style={{ margin: "0 0 10px" }}>{LEGACY_RUN_BANNER}</p>}
      {s.warnings?.map((w) => <p key={w} class="fp-warntext fp-small" role="status" style={{ margin: "0 0 10px" }}>{w}</p>)}
      {/* the intel coverage line when a source was matched in analysed sessions only (spec 2.7); never a run warning */}
      {(() => { const cov = intelCoverage(run.intel); return cov?.partial ? <p class="fp-muted fp-small" data-intel-coverage style={{ margin: "0 0 10px" }}>{cov.text}</p> : null; })()}
      {s.sourceIps?.length > 0 && <p class="fp-muted fp-small" style={{ margin: "0 0 10px" }}>
        This run analysed only source IP{s.sourceIps.length > 1 ? "s" : ""} {s.sourceIps.length > 5 ? `${s.sourceIps.slice(0, 5).join(", ")} and ${s.sourceIps.length - 5} more` : s.sourceIps.join(", ")}.
        CLUSTER only groups sessions from {status.cfg.cluster_min_hosts} or more of the source IPs searched.</p>}
      <div class="fp-tiles">
        <Tile label="Sessions analysed" value={fmtNum(s.sessions)} note={`${fmtWhen(s.at)}${s.source?.rescored ? " · re-scored" : ""}`} />
        <Tile label="Anomalous sessions" value={fmtNum(s.anomalies)} note={`${s.sessions ? ((100 * s.anomalies) / s.sessions).toFixed(1) : 0}% of sessions`} />
        <Tile label="Attack assessment" value={legacy ? "–" : fmtNum(lv.likely + lv.suspected)}
              note={legacy ? "not available for runs made by an older version" : `${fmtNum(lv.likely)} likely · ${fmtNum(lv.suspected)} suspected · ${fmtNum(lv.possible)} possible`} />
        <Tile label="OUTLIER" value={fmtNum(s.outliers)} note={outlierTileNote(run)} />
        <Tile label="CLUSTER groups" value={fmtNum(s.clusters)} note={`≥ ${status.cfg.cluster_min_hosts} source IPs at ≥ ${s.thresholds.cluster}`} />
        <Tile label="Source IPs affected" value={fmtNum(s.hosts)} note={`of ${fmtNum(derived.hosts.length)} active`} />
        {(() => {
          const it = intelTile(run);
          return it.off
            ? <Tile label="Threat intel" value="off" note={<>threat intel is off: <button type="button" class="fp-link" onClick={() => setTab("settings")}>Settings</button></>} />
            : <Tile label="Threat intel" value={it.value} note={it.note} title="Source IPs with a permitted contact to a listed address: open Threat IPs, Show Intel"
                    onClick={it.value === "–" || !showThreats ? undefined : () => showThreats({ show: "intel" })} />;
        })()}
        <Tile label="Campaigns" {...campaignTile(run, historyOn ? history : { on: false })} title="Flagged sessions of this run linked into campaigns: open the Campaigns tab" onClick={() => setTab("campaigns")} />
        <Tile label="Baseline" value={fmtNum(status.baseline.sessions)} note={`${fmtNum(status.baseline.hosts)} source IP profiles${s.learned ? ` · +${s.learned} learned` : ""}`} />
      </div>

      <div class="fp-grid cols-2">
        <Card title="Sessions over time" sub={runMarkPhrase(run, status.cfg)}
              actions={<><Seg value={showTable ? "table" : "chart"} options={[["chart", "Chart"], ["table", "Table"]]} onChange={(v) => setShowTable(v === "table")} /></>}>
          {showTable ? (
            <DataTable maxHeight={300} rows={run.results} onRowClick={(r) => openSession(r.session_id)} initialSort={{ key: "nn_score", dir: "asc" }} columns={[
              { key: "start", label: "Start", render: (r) => fmtTime(r.start) },
              { key: "entity", label: "Source IP", render: (r) => <span class="fp-mono">{r.entity}</span> },
              { key: "nn_score", label: "NN sim.", num: true, render: (r) => fmtScore(r.nn_score) },
              { key: "types", label: "Result", render: (r) => <TypeBadges types={r.types} />, sort: (r) => r.types.length },
            ]} />
          ) : (
            <><Chart height={300} label="Scatter of session similarity over time" option={timelineOption({ results: run.results, thresholds: lineThresholds })}
                     onClick={(p) => p.data?.session_id && openSession(p.data.session_id)} />
              {/* the threshold lines' key, under the chart: a label in the plot covered the sessions beside it */}
              <div class="fp-legend fp-chart-key">{timelineThresholdKeys(lineThresholds).map((k) => (
                <span class="k" key={k.name}><span class={`sw line${k.dashed ? " dashed" : ""}`} aria-hidden="true" />{k.name}</span>))}</div></>
          )}
        </Card>
        <Card title="Similarity to the baseline" sub="Nearest-neighbour cosine similarity of every analysed session. The long left tail is what OUTLIER detection looks at.">
          <Chart height={300} label="Histogram of nearest-neighbour similarity" option={histogramOption({ hist: run.score_hist, thresholds: { outlier: s.thresholds.outlier, cap_outlier: runCapThreshold(run) }, logY: true })} />
        </Card>
      </div>

      <div class="fp-grid cols-2" style={{ marginTop: "14px" }}>
        <Card title="Source IPs to look at" sub={showSource ? "Click a bar to open the source IP in Threat IPs." : "Click a bar to open the source IP in the network graph."}
              actions={<Seg value={metric} onChange={setHostMetric} options={[["anomalies", "By anomalies"],
                ["score", "By max attack score", legacy ? { disabled: true, title: "Not available for runs made by an older version" } : undefined]]} />}>
          {topHosts.length ? (
            <Chart height={Math.max(160, 26 * topHosts.length + 40)} label="Source IPs ranked"
                   option={rankedBarsOption({ items: topHosts.map((h) => ({ label: h.entity, id: h.entity, value: metric === "anomalies" ? h.anomalies : h.score })),
                                              valueName: metric === "anomalies" ? "anomalous sessions" : "max attack score" })}
                   onClick={(p) => p.name && (showSource ? showSource(p.name) : showGraph(p.name))} />
          ) : <div class="fp-muted">No anomalous source IPs in this run.</div>}
        </Card>
        <Card title="What made them stand out" sub="Key signals in anomalous sessions, per source IP (sessions with the signal).">
          {derived.heat.cells.length ? (
            <Chart height={Math.max(220, 26 * derived.heat.kinds.length + 120)} label="Heatmap of key signals by source IP" option={heatmapOption(derived.heat)}
                   onClick={(p) => p.value && showGraph(derived.heat.hosts[p.value[0]])} />
          ) : <div class="fp-muted">No key signals among anomalies.</div>}
        </Card>
      </div>

      {derived.clusters.length > 0 && (
        <Card title="CLUSTER groups" sub={CLUSTER_SUB} style={{ marginTop: "14px" }}>
          <DataTable rowKey={(c) => c.id} rows={derived.clusters} maxHeight={260} onRowClick={(c) => openSession(c.sessions[0])} columns={[
            { key: "id", label: "Cluster" },
            { key: "hosts", label: "Source IPs", render: (c) => <span class="fp-mono">{c.hosts.join(", ")}</span>, sort: (c) => c.hosts.length },
            { key: "size", label: "Sessions", num: true },
            { key: "min_similarity", label: "Similarity", num: true, render: (c) => `${c.min_similarity} – ${c.max_similarity}` },
            { key: "spread", label: "Start spread", num: true, sort: (c) => c.evidence?.start_spread_s ?? null,
              render: (c) => (Number.isFinite(c.evidence?.start_spread_s) ? fmtDur(c.evidence.start_spread_s) : "–") },
            { key: "shared", label: "Shared targets", num: true, sort: (c) => c.evidence?.shared ?? null,
              render: (c) => (c.evidence ? <span title={c.evidence.common_targets?.length ? `Common targets: ${c.evidence.common_targets.join(", ")}` : undefined}>
                {`${fmtNum(c.evidence.shared)} · Jaccard ${c.evidence.jaccard_mean ?? "–"}`}</span> : "–") },
          ]} />
        </Card>
      )}

      {validation && run.anomalies.length > 0 && (
        <Card title="Analyst validation" sub={VALIDATION_SUB} style={{ marginTop: "14px" }}>
          <div class="fp-grid">
            <ValidationTable name="Level" rows={validation.level} />
            <ValidationTable name="Pattern" rows={validation.pattern} />
            <ValidationTable name="Execution" rows={validation.execution} />
          </div>
        </Card>
      )}
    </div>
  );
}
