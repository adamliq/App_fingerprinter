// The Campaigns tab (spec 2.4), "This run": the run's flagged sessions linked into campaigns (a shared CLUSTER, a shared
// indicative external address, the same source IP and pattern, or near-identical sessions with a shared pattern; spec
// 3.14), their timeline and a campaign's detail. Display only: a campaign changes no assessment. The history across days
// is not kept by this version.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Level, TypeBadges } from "../components.jsx";
import { Chart, themeVars, campaignTimelineOption, CELL_WORDS } from "../charts.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { patternMeta, reasonText, DISPOSITION_SHORT } from "../triage.js";
import { LEVEL_RANK } from "../../engine/analyst.js";

const Dash = ({ title }) => <span class="fp-muted" title={title}>–</span>;
export const CLUSTER_ONLY_HELP = "Linked only by one CLUSTER of this run, with no pattern and no shared address: the Overview's CLUSTER groups show the same sessions.";
export const ROUTINE_ONLY_HELP = "One source IP whose sessions are linked only by the routine pattern (new management-service access): often admin work.";
export const HIDE_REVIEWED = "Hide campaigns reviewed as expected or false positive";
export const CAMPAIGNS_SUB = "Flagged sessions of this run linked by a shared CLUSTER, a shared rare external address, the same source IP and "
  + "pattern, or near-identical sessions with a shared pattern. Display only: a campaign changes no assessment. Approved sources are left out.";
/** The note of a run whose similarity links were skipped (the CLI writes the same words, similar_skipped_text). */
export const similarSkippedText = (n, max) => `Similar-session links were not looked for: ${fmtNum(n)} flagged sessions with a pattern, more `
  + `than ${fmtNum(max)}. The campaigns rest on CLUSTER, shared addresses and the same source IP and pattern.`;
/** The timeline's help line (the cell states in words; a lane counts its campaign's sessions only). */
export const TIMELINE_HELP = "a filled cell counts the campaign's flagged sessions; 0, outlined: its source IPs had analysed sessions, none of them in "
  + "this campaign; –, hatched: no session of its source IPs was analysed.";
const REVIEW_WORDS = [["true_positive", "true positive"], ["false_positive", "false positive"], ["expected", "expected"], ["unknown", "unknown"], ["not_reviewed", "not reviewed"]];

/** "2 true positive · 1 expected · 3 not reviewed" (the counts that are not 0). */
export const reviewedText = (r) => REVIEW_WORDS.filter(([k]) => r?.[k]).map(([k, w]) => `${fmtNum(r[k])} ${w}`).join(" · ") || "none";
const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;
const dayRange = (a, b) => (a === b ? a : `${a} → ${b}`);
/** "{n} flagged sessions from {k} source IPs over {d} days ({first} → {last} UTC)." */
const utcText = (t) => fmtTime(t).replace(/Z$/, "");
export const campaignSentence = (d) => `${plural(d.sessions_n, "flagged session")} from ${plural(d.sources.length, "source IP")} over `
  + `${plural(d.days.length, "day")} (${utcText(d.first)} → ${utcText(d.last)} UTC).`;
const cellText = (c) => (c.state === "flagged" ? String(c.n) : c.state === "analysed" ? "0" : "–");
const levelOf = (x) => (Object.hasOwn(LEVEL_RANK, x) ? LEVEL_RANK[x] : -1);

// the list's sort keys (controlled table): the default order is the worker's (rows as given)
const SORTS = {
  id: (r) => Number(r.id.slice(1)), level: (r) => levelOf(r.max_level), sources: (r) => r.sources.length, sessions: (r) => r.sessions,
  days: (r) => r.days.length, patterns: (r) => r.patterns.length, linked: (r) => r.linked_by.join("; "),
  intel: (r) => (r.intel.reason ? -1 : r.intel.keys.length), reviewed: (r) => r.sessions - r.reviewed.not_reviewed,
};
/** The list in the order asked for; reviewed-away campaigns (dimmed) last in every order. */
export function sortCampaignRows(rows, sort) {
  if (!sort || !SORTS[sort.key]) return rows;
  const val = SORTS[sort.key], sign = sort.dir === "asc" ? 1 : -1;
  const cmp = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
  return [...rows].sort((a, b) => (a.dimmed - b.dimmed) || sign * cmp(val(a), val(b)) || Number(a.id.slice(1)) - Number(b.id.slice(1)));
}

function listColumns() {
  const dim = (r, x) => (r.dimmed ? <span class="fp-muted">{x}</span> : x);
  return [
    { key: "id", label: "Campaign", nowrap: true, render: (r) => dim(r, <span>
      <b class="fp-mono">{r.id}</b>
      {r.cluster_only && <span class="fp-tag" title={CLUSTER_ONLY_HELP}>cluster only</span>}
      {r.routine_only && <span class="fp-tag" title={ROUTINE_ONLY_HELP}>one source, routine pattern</span>}
      {r.dimmed && <span class="fp-tag" title="Every session is reviewed as expected or false positive">reviewed</span>}
    </span>) },
    { key: "level", label: "Max level", nowrap: true, render: (r) => (r.max_level ? <Level level={r.max_level} /> : <Dash title="no assessment" />) },
    { key: "sources", label: "Source IPs", num: true, render: (r) => dim(r, <span title={r.sources.join(", ")}>{fmtNum(r.sources.length)}</span>) },
    { key: "sessions", label: "Sessions", num: true, render: (r) => dim(r, fmtNum(r.sessions)) },
    { key: "days", label: "Days", num: true, render: (r) => dim(r, <span title={dayRange(r.first_day, r.last_day)}>{fmtNum(r.days.length)}</span>) },
    { key: "patterns", label: "Patterns", render: (r) => dim(r, r.patterns.length ? <span class="fp-small">{r.patterns.map((k) => patternMeta(k).name).join(", ")}</span> : <span class="fp-muted">none</span>) },
    { key: "linked", label: "Linked by", render: (r) => dim(r, <span class="fp-small">{r.linked_by.join("; ")}</span>) },
    { key: "intel", label: "Intel", render: (r) => (r.intel.reason ? <span class="fp-muted" title={reasonText(r.intel.reason)}>– <span class="fp-small">({reasonText(r.intel.reason)})</span></span>
      : r.intel.keys.length ? <span class="fp-mono fp-small">{r.intel.keys.join(", ")}</span> : <span class="fp-muted">none</span>) },
    { key: "reviewed", label: "Reviewed", render: (r) => dim(r, <span class="fp-small">{reviewedText(r.reviewed)}</span>) },
  ];
}

/** A timeline (its chart, or its Table view: the same cells as text). lanes: [{label, cells}]. */
function Timeline({ lanes, buckets, unit, label, onLane, tableView }) {
  const t = tableView ? null : themeVars();
  if (!lanes.length || !buckets.length) return <p class="fp-muted fp-small">No time buckets.</p>;
  if (tableView) {
    const rows = buckets.map((b, i) => ({ b, i }));
    return (
      <DataTable rows={rows} rowKey={(r) => String(r.b)} sortable={false} maxHeight={360} label={`${label} (table)`} columns={[
        { key: "t", label: unit >= 86400 ? "Day (UTC)" : "Hour (UTC)", nowrap: true, render: (r) => fmtTime(r.b).slice(0, unit >= 86400 ? 10 : 16) },
        ...lanes.map((l) => ({ key: l.label, label: l.label, num: true, render: (r) => {
          const c = l.cells[r.i];
          return <span title={CELL_WORDS[c.state]}>{cellText(c)}</span>;
        } })),
      ]} />
    );
  }
  return (
    <Chart option={campaignTimelineOption({ lanes, buckets, unit, t })} height={Math.max(140, 76 + 26 * lanes.length)}
           label={`${label}: ${lanes.length} lanes over ${buckets.length} ${unit >= 86400 ? "days" : "hours"}; a cell is flagged (its count), `
             + "analysed with none in this campaign (0) or – (no analysed session). The Table view lists the cells."}
           onClick={(p) => { const l = lanes[p?.value?.[1]]; if (l && onLane) onLane(l); }} />
  );
}

function Detail({ d, onClose }) {
  const { openSession, showAnomalies, showThreats, showGraph } = useContext(Ctx);
  const [tableView, setTableView] = useState(false);
  return (
    <Card title={`Campaign ${d.id}`} actions={<button class="fp-btn sm" type="button" onClick={onClose}>Close</button>}>
      <p style={{ margin: "0 0 6px" }}>{campaignSentence(d)}</p>
      <p class="fp-small" style={{ margin: "0 0 8px" }}>
        Linked by: {d.linked_by.join("; ")}
        {d.cluster_only && <span class="fp-tag" title={CLUSTER_ONLY_HELP}>cluster only</span>}
        {d.routine_only && <span class="fp-tag" title={ROUTINE_ONLY_HELP}>one source, routine pattern</span>}
      </p>
      <div class="fp-row" style={{ margin: "0 0 10px" }}>
        {showAnomalies && <button class="fp-btn sm" type="button" onClick={() => showAnomalies({ campaign: d.id })}>Open in Anomalies</button>}
        {showThreats && <button class="fp-btn sm" type="button" onClick={() => showThreats({ campaign: d.id })}>Show in Threat IPs</button>}
        <button class="fp-btn sm" type="button" title={d.sources.length > 50 ? `The first 50 of ${fmtNum(d.sources.length)} source IPs` : undefined}
                onClick={() => showGraph(d.sources, { from: "Campaigns" })}>Show in network graph</button>
      </div>
      <h3>Source IPs over time
        <button class="fp-btn sm" type="button" style={{ marginLeft: "8px" }} aria-pressed={tableView ? "true" : "false"} onClick={() => setTableView(!tableView)}>{tableView ? "Chart view" : "Table view"}</button>
      </h3>
      {d.lanes_more > 0 && <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>The {fmtNum(d.lanes.length)} source IPs with the most member sessions.</p>}
      <Timeline lanes={d.lanes.map((l) => ({ label: l.ip, cells: l.cells }))} buckets={d.buckets} unit={d.unit} label={`Source IPs of ${d.id} over time`} tableView={tableView} />
      {d.lanes_more > 0 && <p class="fp-small fp-muted">and {plural(d.lanes_more, "more source IP", "more source IPs")} (see Member sessions)</p>}
      <h3>Member sessions</h3>
      <DataTable rows={d.sessions} sortable={false} maxHeight={320} onRowClick={(r) => openSession(r.session_id)} label={`Sessions of ${d.id}`} columns={[
        { key: "day", label: "Day (UTC)", nowrap: true },
        { key: "entity", label: "Source IP", render: (r) => <span class="fp-mono">{r.entity}</span> },
        { key: "start", label: "Start (UTC)", nowrap: true, render: (r) => fmtTime(r.start) },
        { key: "level", label: "Level", render: (r) => (r.level ? <Level level={r.level} /> : <Dash title="no assessment" />) },
        { key: "patterns", label: "Patterns", render: (r) => (r.patterns.length ? <span class="fp-small">{r.patterns.map((k) => patternMeta(k).name).join(", ")}</span> : <span class="fp-muted">none</span>) },
        { key: "types", label: "Flagged", render: (r) => <TypeBadges types={r.types} /> },
        { key: "disposition", label: "Disposition", render: (r) => (r.disposition ? DISPOSITION_SHORT[r.disposition] || r.disposition : <span class="fp-muted">not reviewed</span>) },
      ]} />
      <h3>Addresses</h3>
      {d.addresses.length ? (
        <DataTable rows={d.addresses} rowKey={(r) => r.address} sortable={false} maxHeight={260} label={`Addresses of ${d.id}`} columns={[
          { key: "address", label: "Address", render: (r) => <span class="fp-mono">{r.address}</span> },
          { key: "sources", label: "Source IPs", render: (r) => <span class="fp-mono fp-small">{r.sources.join(", ")}</span> },
          { key: "shared", label: "Links", render: (r) => (r.shared ? "shared" : <span class="fp-muted">one source IP</span>) },
          { key: "same24", label: "Note", render: (r) => (r.same24.length ? <span class="fp-small fp-muted" title="Shown, never a link">same /24 as {r.same24.join(", ")}</span> : "") },
        ]} />
      ) : <p class="fp-small fp-muted">No indicative address.</p>}
      <h3>Why linked</h3>
      {d.links.length ? (
        <ul class="fp-small" style={{ margin: "0 0 8px", paddingLeft: "18px" }}>
          {d.links.map((l, i) => (
            <li key={i}>{l.words}: <span class="fp-mono">{l.a_entity}</span> and <span class="fp-mono">{l.b_entity}</span>
              {l.kind === "host_pattern" ? <span class="fp-muted"> ({patternMeta(l.key.split("|").pop()).name})</span>
                : l.kind === "similar" ? <span class="fp-muted"> (both with {patternMeta(l.key).name}; cosine {l.cos})</span> : null}</li>
          ))}
        </ul>
      ) : <p class="fp-small fp-muted">No link: one CLUSTER member, its other members are from approved sources.</p>}
      <dl class="fp-kv">
        <dt>Concurrency</dt><dd>{d.concurrency ? `${plural(d.concurrency.sources, "source IP")} active in one hour at most (${utcText(d.concurrency.hour).slice(0, 16)} UTC)` : "–"}</dd>
        <dt>Approved sources</dt><dd>{d.approved_left_out ? `${plural(d.approved_left_out, "flagged session")} from approved sources left out of linking in this run` : "none left out in this run"}</dd>
        <dt>Intel</dt><dd>{d.intel.reason ? <span>– <span class="fp-muted">({reasonText(d.intel.reason)})</span></span> : d.intel.keys.length ? d.intel.keys.join(", ") : "none"}</dd>
      </dl>
    </Card>
  );
}

export function CampaignsView() {
  const { engine, run, status, dispositions, focus, setFocus, setTab, toast } = useContext(Ctx);
  const [data, setData] = useState(null);
  const [sel, setSel] = useState(null);
  const [sort, setSort] = useState(null); // null: the default order (the worker's)
  const [hideReviewed, setHideReviewed] = useState(false);
  const [tableView, setTableView] = useState(false);

  // "show campaign" from another view: its detail, once
  useEffect(() => {
    if (!focus.campaign) return;
    setSel(focus.campaign);
    setFocus((f) => ({ ...f, campaign: null }));
  }, [focus.campaign]);
  useEffect(() => {
    if (!run) { setData(null); return undefined; }
    let alive = true;
    engine.call("campaigns", { scope: "run", id: sel })
      .then((d) => alive && setData({ ...d, asked: sel }), (e) => { if (alive) { setData(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [run?.at, sel, dispositions]);
  const rows = useMemo(() => {
    const all = (data?.rows || []).filter((r) => !hideReviewed || !r.dimmed);
    return sortCampaignRows(all, sort);
  }, [data, sort, hideReviewed]);

  if (!run) {
    return status?.baseline?.sessions ? <Empty title="No detection run yet">No detection run yet: load data and Analyse on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>
      : <Empty title="No baseline yet">Build a baseline first. Open <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  }
  if (!data) return <div class="fp-muted" role="status">Loading…</div>;
  if (data.age) {
    return (
      <Card title="Campaigns" sub={CAMPAIGNS_SUB}>
        <p class="fp-warntext" role="status">Campaigns in this run: – ({reasonText(data.age)}).</p>
      </Card>
    );
  }
  if (!data.flagged) return <Empty title="No campaigns">No flagged sessions, so no campaigns.</Empty>;
  const d = data.detail && data.detail.id === sel ? data.detail : null;
  const tl = data.timeline;
  const laneRows = new Map((data.rows || []).map((r) => [r.id, r]));
  const lanes = (tl?.lanes || []).map((l) => ({ label: l.id, cells: l.cells, row: laneRows.get(l.id) }));
  const header = `Campaign history: off · ${plural(data.flagged, "flagged session")} in this run · `
    + `${plural(data.approved_left_out, "approved session")} left out · ${plural(data.rows.length, "campaign")}`
    + `${data.cluster_only ? ` (${fmtNum(data.cluster_only)} cluster only)` : ""}`;
  return (
    <div class="fp-grid">
      <Card title="Campaigns: this run" sub={CAMPAIGNS_SUB}
            actions={lanes.length > 0 && <button class="fp-btn sm" type="button" aria-pressed={tableView ? "true" : "false"} onClick={() => setTableView(!tableView)}>{tableView ? "Chart view" : "Table view"}</button>}>
        <p class="fp-small" role="status" style={{ margin: "0 0 8px" }}>{header}.</p>
        {data.similar_skipped > 0 && <p class="fp-small fp-warntext" style={{ margin: "0 0 8px" }}>{similarSkippedText(data.similar_skipped, data.similar_max)}</p>}
        {lanes.length > 0 ? <>
          <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>{`${lanes.length === 1 ? "The campaign" : `The first ${fmtNum(lanes.length)} campaigns of the list's default order`}, by ${tl.unit >= 86400 ? "UTC day" : "hour (UTC)"}: `
            + `${TIMELINE_HELP} Click a lane to open the campaign.`}</p>
          <Timeline lanes={lanes} buckets={tl.buckets} unit={tl.unit} label="Campaigns over time" tableView={tableView} onLane={(l) => setSel(l.label)} />
          {tl.more > 0 && <p class="fp-small fp-muted">and {fmtNum(tl.more)} more in the list</p>}
        </> : <p class="fp-muted">No campaigns: no two flagged sessions share a CLUSTER, an indicative address, or a source IP and pattern{data.similar_skipped > 0 ? " (similar sessions were not compared)" : ", and none is similar enough"}.</p>}
      </Card>
      {d && <Detail key={`${d.id}|${run.at}`} d={d} onClose={() => setSel(null)} />}
      {sel && !d && data.asked === sel && data.detail === null && <p class="fp-small fp-muted" role="status">{sel} is not a campaign of this run.</p>}
      {data.rows.length > 0 && (
        <Card title="Campaigns in this run">
          <div class="fp-row" style={{ marginBottom: "8px" }}>
            <label class="fp-check"><input type="checkbox" checked={hideReviewed} onChange={(e) => setHideReviewed(e.target.checked)} /> {HIDE_REVIEWED}</label>
          </div>
          <DataTable rows={rows} rowKey={(r) => r.id} columns={listColumns()} selectedKey={sel} sort={sort} onSort={setSort} maxHeight={480}
                     onRowClick={(r) => setSel(r.id)} label="Campaigns in this run" />
        </Card>
      )}
    </div>
  );
}
