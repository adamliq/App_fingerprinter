// The Patterns tab (spec 2.3): the attack-type patterns looked for in the last run, each with its flagged sessions (anomalies,
// by level) and the sessions that matched it without being flagged (listed, never assessed: only OUTLIER and CLUSTER flag a
// session), a chart of their source IPs, and a drill-down per pattern; and the detection catalogue (what FortiPrint looks
// for, and what firewall traffic logs cannot show).
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Seg, TypeBadges, Level, rowIn } from "../components.jsx";
import { Chart, themeVars } from "../charts.jsx";
import { fmtNum, fmtTime } from "../format.js";
import {
  patternMeta, ceilingText, attackOf, levelCountsText, notFlaggedText, patternsFooter, reasonText, analystValidation, ratePct,
  NOT_FLAGGED_TITLE, ROUTINE_HELP, PATTERNS_SUB, COVERAGE, catalogueFooter, LEVEL_ORDER, CATALOGUE, runAge, evidenceReasonText,
} from "../triage.js";

const PAGE = 50;
const SHOW = [["all", "All"], ["flagged", "With flagged sessions"], ["not_flagged", "Not flagged only"]];
const VIEWS = [["library", "Library"], ["catalogue", "Catalogue"]];
const LEVEL_WORD = { likely: "likely", suspected: "suspected", possible: "possible", unknown: "unknown", no_indication: "no indication" };
const Dash = ({ title }) => <span class="fp-muted" title={title}>–</span>;
// "not flagged": not an anomaly, never assessed (muted, dashed underline, its meaning on hover)
export const NotFlagged = ({ children = "not flagged" }) => <span class="fp-notflagged" title={NOT_FLAGGED_TITLE}>{children}</span>;

/** The chart's series: a segment per level of the source IPs' flagged sessions, then the hatched "not flagged" one. */
const SEGMENTS = [["likely", "critical"], ["suspected", "serious"], ["possible", "warning"], ["unknown", "base"], ["no_indication", "text2"]];

/**
 * "Source IPs per pattern" (ECharts option): a horizontal bar per pattern (in the table's order), stacked by the highest
 * level of each source IP's flagged sessions with it, and a hatched "not flagged" segment for the source IPs with only
 * unflagged sessions with it. rows: patternLibrary rows (sources_by_level); t: themeVars(). A segment at 0 is no data
 * (null), so ECharts draws nothing for it (at 0 the dashed border of "not flagged" drew a tick at the bar's end); the
 * tooltip still reads 0 for it.
 */
export function patternChartOption({ rows, t }) {
  const axis = { axisLine: { lineStyle: { color: t.axis } }, axisTick: { lineStyle: { color: t.axis } }, axisLabel: { color: t.text2, fontSize: 11 },
                 splitLine: { lineStyle: { color: t.grid } }, nameTextStyle: { color: t.text2, fontSize: 11 } };
  const names = rows.map((r) => patternMeta(r.key).name);
  const series = SEGMENTS.map(([lv, c]) => ({
    name: LEVEL_WORD[lv], type: "bar", stack: "sources", barMaxWidth: 18, itemStyle: { color: t[c] },
    data: rows.map((r) => r.sources_by_level?.[lv] || null),
  }));
  series.push({
    name: "not flagged", type: "bar", stack: "sources", barMaxWidth: 18,
    itemStyle: { color: t.surface, borderColor: t.text2, borderWidth: 1, borderType: "dashed",
                 decal: { symbol: "rect", symbolSize: 1, color: t.text2, dashArrayX: [1, 0], dashArrayY: [2, 4], rotation: -Math.PI / 4 } },
    data: rows.map((r) => r.sources_by_level?.not_flagged || null),
  });
  return {
    animation: false,
    legend: { top: 0, textStyle: { color: t.text2, fontSize: 11 }, itemWidth: 14, itemHeight: 10 },
    grid: { left: 8, right: 24, top: 30, bottom: 28, containLabel: true },
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, confine: true, backgroundColor: t.surface, borderColor: t.axis, textStyle: { color: t.text, fontSize: 12 },
               valueFormatter: (v) => fmtNum(Number(v) || 0) },
    xAxis: { type: "value", name: "source IPs", nameLocation: "middle", nameGap: 22, minInterval: 1, ...axis },
    yAxis: { type: "category", data: names, inverse: true, ...axis, splitLine: { show: false } },
    series,
  };
}

/** The chart's numbers as a table (its Table view). */
function ChartTable({ rows }) {
  return (
    <DataTable rows={rows} rowKey={(r) => r.key} maxHeight={360} label="Source IPs per pattern" columns={[
      { key: "key", label: "Pattern", sort: (r) => patternMeta(r.key).name, render: (r) => patternMeta(r.key).name },
      ...SEGMENTS.map(([lv]) => ({ key: lv, label: LEVEL_WORD[lv], num: true, sort: (r) => r.sources_by_level?.[lv] ?? -1,
                                     render: (r) => (r.sources_by_level ? fmtNum(r.sources_by_level[lv]) : <Dash />) })),
      { key: "not_flagged", label: "not flagged", num: true, sort: (r) => r.sources_by_level?.not_flagged ?? -1,
        render: (r) => (typeof r.sources_by_level?.not_flagged === "number" ? fmtNum(r.sources_by_level.not_flagged) : <Dash />) },
      { key: "sources", label: "Source IPs", num: true, render: (r) => (typeof r.sources === "number" ? fmtNum(r.sources) : <Dash />) },
    ]} />
  );
}

/**
 * The Flagged cell: a bar stacked by level (its picture) and the counts in words: "3 likely" for one level, "6 (1 likely,
 * 4 suspected, 1 possible)" for more.
 */
function FlaggedCell({ row, age }) {
  if (row.flagged === null) return <Dash title={reasonText(age)} />;
  if (!row.flagged) return <span>0</span>;
  const levels = LEVEL_ORDER.filter((l) => row.flagged_by_level?.[l]);
  return (
    <span class="fp-flagged">
      <span class="fp-stack" aria-hidden="true">{levels.map((l) => (
        <i key={l} class={`lv-${l}`} style={{ flexGrow: row.flagged_by_level[l] }} />))}</span>
      {levels.length === 1 ? <span>{levelCountsText(row.flagged_by_level)}</span>
        : <span>{fmtNum(row.flagged)} <span class="fp-small fp-muted">({levelCountsText(row.flagged_by_level)})</span></span>}
    </span>
  );
}

function libraryColumns({ age, confirmed, showSource }) {
  return [
    { key: "pattern", label: "Pattern", sort: (r) => patternMeta(r.key).name, render: (r) => {
      const m = patternMeta(r.key);
      return (
        <span>
          <span title={r.key}>{m.name}</span>
          {m.family && <span class="fp-tag" title={`family: ${m.family}`}>{m.family}</span>}
          {m.routine && <span class="fp-tag" title={ROUTINE_HELP}>routine</span>}
        </span>
      );
    } },
    { key: "ceiling", label: "Ceiling", nowrap: true, sort: (r) => patternMeta(r.key).qualifier,
      render: (r) => <span class="fp-muted">{ceilingText(patternMeta(r.key).qualifier)}</span> },
    { key: "attack", label: "ATT&CK", nowrap: true, sort: (r) => attackOf(patternMeta(r.key).attack).id || "", render: (r) => {
      const a = attackOf(patternMeta(r.key).attack);
      return a.id ? <span title={a.text}>{a.id} (possible)</span> : <span class="fp-muted">no technique</span>;
    } },
    { key: "flagged", label: "Flagged", sort: (r) => r.flagged ?? -1, render: (r) => <FlaggedCell row={r} age={age} /> },
    { key: "not_flagged", label: "Not flagged", num: true, sort: (r) => r.not_flagged ?? -1,
      render: (r) => (r.not_flagged === null ? <Dash title={reasonText(age)} /> : <NotFlagged>{notFlaggedText(r)}</NotFlagged>) },
    { key: "sources", label: "Source IPs", num: true, sort: (r) => r.sources ?? r.flagged_sources ?? -1, render: (r) => (
      <span>
        {r.sources === null ? <Dash title={reasonText(age)} /> : fmtNum(r.sources)}
        {r.flagged_sources !== null && <span class="fp-small fp-muted fp-block">{fmtNum(r.flagged_sources)} flagged</span>}
      </span>) },
    // a run in an older format has no record of them (null); a 0.4.x run none of its unflagged sessions: "–" when it lists none
    { key: "top", label: "Top source IPs", sort: (r) => r.top_sources?.[0]?.ip ?? "", render: (r) => (!r.top_sources || (!r.top_sources.length && age)
      ? <Dash title={reasonText(age)} /> : r.top_sources.length ? (
      <span class="fp-tops">{r.top_sources.map((s) => (showSource
        ? <button key={s.ip} class="fp-link fp-mono" type="button" title={`${s.ip}: ${s.flagged} flagged of ${s.sessions} sessions - open in Threat IPs`}
                  onClick={(e) => { e.stopPropagation(); showSource(s.ip); }}>{s.ip}</button>
        : <span key={s.ip} class="fp-mono" title={`${s.flagged} flagged of ${s.sessions} sessions`}>{s.ip}</span>))}</span>)
      : <span class="fp-muted">none</span>) },
    { key: "catalogue", label: "Catalogue", nowrap: true, sort: (r) => patternMeta(r.key).catalogue.join(","),
      render: (r) => <span class="fp-mono fp-small">{patternMeta(r.key).catalogue.join(", ") || "none"}</span> },
    { key: "confirmed", label: "Confirmed", num: true, sort: (r) => confirmed.get(r.key)?.confirmed_rate ?? -1,
      title: "Confirmed rate of the pattern's flagged sessions from your dispositions: true positives ÷ (true positives + false positives + expected), as on the Overview.",
      render: (r) => {
        if (age === "before_040") return <Dash title={reasonText(age)} />;
        const v = confirmed.get(r.key);
        return v && v.confirmed_rate !== null ? <span title={`${fmtNum(v.true_positive)} true positive of ${fmtNum(v.true_positive + v.false_positive + v.expected)} judged`}>{ratePct(v.confirmed_rate)}</span>
          : <Dash title="no flagged session with this pattern has a true positive, false positive or expected disposition" />;
      } },
  ];
}

/**
 * One pattern's sessions: flagged first (level, score), then not flagged (start); pages of 50. Keyed by the pattern, Hide
 * approved sources and the run (PatternsView), so another of them starts a new card at the first page with nothing shown
 * until its answer: never the rows of the pattern shown before, nor a request at its page.
 */
function DrillDown({ pattern, hideApproved, onClose }) {
  const { engine, run, toast, openSession, showAnomalies, showThreats, showGraph } = useContext(Ctx);
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const m = patternMeta(pattern);
  useEffect(() => {
    let alive = true;
    engine.call("patterns", { view: "sessions", key: pattern, offset, limit: PAGE, hideApproved })
      .then((d) => alive && setData(d), (e) => { if (alive) { setData(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [pattern, offset, hideApproved, run?.at]);
  // the rows and the line under them are of one answer (its offset), also while the next page is asked for
  const total = data?.total ?? 0, rows = data?.rows || [], from = data?.offset ?? 0, age = data?.age ?? null;
  const cols = [
    { key: "entity", label: "Source IP", render: (r) => <span class="fp-mono">{r.entity}</span> },
    { key: "start", label: "Start (UTC)", nowrap: true, render: (r) => fmtTime(r.start) },
    { key: "flagged", label: "Flagged", render: (r) => (r.flagged ? <TypeBadges types={r.types} /> : <NotFlagged />) },
    { key: "level", label: "Level", render: (r) => (r.flagged ? (r.level ? <Level level={r.level} /> : <Dash />) : <NotFlagged />) },
    { key: "evidence", label: "Evidence", render: (r) => (r.evidence ? <span class="fp-small">{r.evidence}</span> : <Dash title={evidenceReasonText(r.evidence_reason)} />) },
    ...(hideApproved ? [] : [{ key: "approved", label: "Approved", render: (r) => (r.approved ? <span class="fp-tag" style={{ marginLeft: 0 }}>approved source</span> : <span class="fp-muted">no</span>) }]),
  ];
  const sources = data?.sources || [];
  return (
    <Card title={`Pattern: ${m.name}`} actions={<button class="fp-btn sm" type="button" onClick={onClose}>Close</button>}>
      <dl class="fp-kv" style={{ margin: "0 0 8px" }}>
        <dt>Ceiling</dt><dd>{ceilingText(m.qualifier)} <span class="fp-muted fp-small">(never a level by itself)</span></dd>
        <dt>ATT&amp;CK</dt><dd>{m.attack || "no technique"}</dd>
        <dt>Validate</dt><dd>{m.validate || "–"}</dd>
        <dt>Not visible in firewall logs:</dt><dd>{m.gaps.length ? m.gaps.map((g) => `${g.id} ${g.title}`).join("; ") : "none listed"}</dd>
      </dl>
      {m.routine && <p class="fp-small fp-note">{ROUTINE_HELP}</p>}
      <div class="fp-row" style={{ margin: "8px 0" }}>
        {showAnomalies && <button class="fp-btn sm" type="button" onClick={() => showAnomalies({ pattern })}>Show in Anomalies</button>}
        {showThreats && <button class="fp-btn sm" type="button" onClick={() => showThreats({ pattern })}>Show in Threat IPs</button>}
        <button class="fp-btn sm" type="button" disabled={!sources.length} title={sources.length > 50 ? `The first 50 of ${fmtNum(sources.length)} source IPs` : undefined}
                onClick={() => showGraph(sources, { from: "Patterns" })}>Show in network graph</button>
      </div>
      {age === "before_050" && <p class="fp-small fp-warntext" role="status">Sessions not flagged: – ({reasonText(age)}).</p>}
      <DataTable rows={rows} columns={cols} sortable={false} maxHeight={560} onRowClick={(r) => openSession(r.session_id)} label={`Sessions with ${m.name}`} />
      <div class="fp-row" style={{ justifyContent: "space-between", marginTop: "8px" }}>
        <span class="fp-small fp-muted" role="status">
          {!data ? "Loading…" : age === "before_040" ? `Sessions: – (${reasonText(age)}).`
            : total ? `Sessions ${fmtNum(from + 1)}-${fmtNum(Math.min(from + PAGE, total))} of ${fmtNum(total)}`
            : age ? "No flagged session with this pattern in this run." : "No session with this pattern in this run."}
          {data?.hidden ? ` · ${fmtNum(data.hidden)} not-flagged ${data.hidden === 1 ? "session" : "sessions"} from approved sources hidden` : ""}
        </span>
        <span class="fp-row">
          <button class="fp-btn sm" type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous {PAGE}</button>
          <button class="fp-btn sm" type="button" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next {PAGE}</button>
        </span>
      </div>
    </Card>
  );
}

/** The catalogue (spec 3.9): every detection, signal, intel source and gap, with this run's sessions per signal. */
function CatalogueView() {
  const { engine, run, toast } = useContext(Ctx);
  const [cov, setCov] = useState("all");
  const [data, setData] = useState(null);
  useEffect(() => {
    let alive = true;
    engine.call("patterns", { view: "catalogue" }).then((d) => alive && setData(d), (e) => alive && toast(e.message, "error"));
    return () => { alive = false; };
  }, [run?.at]);
  const all = data?.rows || CATALOGUE.rows;
  const rows = cov === "all" ? all : all.filter((r) => r.coverage === cov);
  return (
    <>
      <div class="fp-row" style={{ marginBottom: "10px" }}>
        <Seg value={cov} options={[["all", "All"], ...Object.keys(COVERAGE).map((c) => [c, c])]} onChange={setCov} />
      </div>
      <DataTable rows={rows} rowKey={(r) => r.id} maxHeight={640} label="Detection catalogue" columns={[
        { key: "id", label: "Id", nowrap: true, render: (r) => <span class="fp-mono">{r.id}</span> },
        { key: "title", label: "Title" },
        { key: "kind", label: "Kind", nowrap: true },
        { key: "coverage", label: "Coverage", nowrap: true, render: (r) => <span><span aria-hidden="true">{COVERAGE[r.coverage]?.icon} </span>{COVERAGE[r.coverage]?.label || r.coverage}</span> },
        { key: "signal", label: "Signal or rule", sort: (r) => r.signal || r.rule || "", render: (r) => (r.signal ? <span class="fp-mono fp-small">{r.signal}</span> : <span class="fp-small">{r.rule || "none"}</span>) },
        { key: "patterns", label: "Feeds pattern", sort: (r) => (r.patterns || []).join(","), render: (r) => (r.patterns?.length ? r.patterns.map((k) => patternMeta(k).name).join(", ") : <span class="fp-muted">none</span>) },
        { key: "thresholds", label: "Threshold", sort: (r) => (r.config || []).join(","), render: (r) => ((r.thresholds || []).length
          ? <span class="fp-mono fp-small">{r.thresholds.map(([k, v]) => `${k} ${v ?? "–"}`).join(", ")}</span> : <span class="fp-muted">none</span>) },
        { key: "run", label: "This run", sort: (r) => (r.run ? r.run.flagged + r.run.not_flagged : -1), render: (r) => (r.run
          ? <span>{fmtNum(r.run.flagged)} flagged / <NotFlagged>{fmtNum(r.run.not_flagged)} not flagged</NotFlagged></span>
          : <span class="fp-muted">no signal</span>) },
        { key: "note", label: "Note", render: (r) => <span class="fp-small">{r.note || ""}</span> },
      ]} />
      <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>{catalogueFooter(all)}</p>
    </>
  );
}

export function PatternsView() {
  const { engine, run, status, dispositions, focus, setFocus, setTab, toast, showSource } = useContext(Ctx);
  const [view, setView] = useState("library");
  const [show, setShow] = useState("all");
  const [hideApproved, setHideApproved] = useState(true);
  const [data, setData] = useState(null);
  const [sel, setSel] = useState(null);
  const [tableView, setTableView] = useState(false);
  const box = useRef(null);

  // "show pattern" from another view: its drill-down, once
  useEffect(() => {
    if (!focus.pattern) return;
    setView("library"); setSel(focus.pattern);
    setFocus((f) => ({ ...f, pattern: null }));
  }, [focus.pattern]);
  useEffect(() => {
    if (!run) { setData(null); return; }
    let alive = true;
    engine.call("patterns", { view: "library", hideApproved })
      .then((d) => alive && setData(d), (e) => { if (alive) { setData(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [run?.at, hideApproved]);
  const confirmed = useMemo(() => new Map(run && data && runAge(run) !== "before_040"
    ? analystValidation(run.anomalies, dispositions?.entries).pattern.map((r) => [r.key, r]) : []), [run, data, dispositions]);

  if (!run) {
    return status?.baseline?.sessions ? <Empty title="No detection run yet">No detection run yet: load data and Analyse on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>
      : <Empty title="No baseline yet">Build a baseline first. Open <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  }
  // which version made the run (the worker's answer says so too)
  const age = data ? data.age ?? null : runAge(run);
  const all = data?.rows || [];
  const rows = show === "flagged" ? all.filter((r) => r.flagged > 0) : show === "not_flagged" ? all.filter((r) => r.not_flagged > 0) : all;
  const selRow = sel && all.find((r) => r.key === sel) ? sel : null;
  const chartRows = all.filter((r) => r.sources_by_level);
  const t = view === "library" && chartRows.length && !tableView ? themeVars() : null;
  // Close on the drill-down gives the focus back to the pattern's row (the button it was on goes with the card)
  const closeDrillDown = () => {
    const row = rowIn(box.current, selRow);
    setSel(null);
    row?.focus();
  };
  return (
    <div class="fp-grid" ref={box}>
      <Card title="Patterns" sub={PATTERNS_SUB} actions={<Seg value={view} options={VIEWS} onChange={setView} />}>
        {view === "catalogue" ? <CatalogueView /> : <>
          <div class="fp-row" style={{ marginBottom: "10px" }}>
            <Seg value={show} options={SHOW} onChange={setShow} />
            <label class="fp-check"><input type="checkbox" checked={hideApproved} onChange={(e) => setHideApproved(e.target.checked)} /> Hide approved sources</label>
          </div>
          {age && <p class="fp-small fp-warntext" role="status" style={{ margin: "0 0 10px" }}>{age === "before_040" ? "Counts" : "Not flagged"}: – ({reasonText(age)}).</p>}
          {!data ? <div class="fp-muted" role="status">Loading…</div> : <>
            <DataTable rows={rows} rowKey={(r) => r.key} columns={libraryColumns({ age, confirmed, showSource })} selectedKey={selRow} maxHeight={640}
                       onRowClick={(r) => setSel(r.key)} label="Pattern library" />
            <div class="fp-small fp-muted" style={{ marginTop: "8px" }}>
              {patternsFooter(data.totals, age).map((line, i) => <p key={i} style={{ margin: "2px 0" }}>{line}</p>)}
            </div>
          </>}
        </>}
      </Card>
      {view === "library" && data && chartRows.length > 0 && (
        <Card title="Source IPs per pattern" sub="Each bar counts a pattern's source IPs by the highest level of their flagged sessions with it; the hatched part counts source IPs with only sessions that were not flagged. Click a bar to open the pattern."
              actions={<button class="fp-btn sm" type="button" aria-pressed={tableView ? "true" : "false"} onClick={() => setTableView(!tableView)}>{tableView ? "Chart view" : "Table view"}</button>}>
          {tableView ? <ChartTable rows={chartRows} /> : (
            <Chart option={patternChartOption({ rows: chartRows, t })} height={Math.max(220, 34 + 28 * chartRows.length)}
                   label={`Source IPs per pattern: a bar for each of ${chartRows.length} patterns, stacked by level and not flagged. The Table view lists the numbers.`}
                   onClick={(p) => { const r = chartRows[p?.dataIndex]; if (r) setSel(r.key); }} />
          )}
        </Card>
      )}
      {view === "library" && selRow && <DrillDown key={`${selRow}|${hideApproved}|${run.at}`} pattern={selRow} hideApproved={hideApproved} onClose={closeDrillDown} />}
    </div>
  );
}

