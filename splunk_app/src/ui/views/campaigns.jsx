// The Campaigns tab (spec 2.4): "Across days" (the campaign history kept in this browser, spec 3.15: K ids) and "This run"
// (the run's flagged sessions linked into campaigns: a shared CLUSTER, a shared indicative external address, the same source
// IP and pattern, or near-identical sessions with a shared pattern; spec 3.14: R ids), their timeline and a campaign's
// detail. Display only: a campaign changes no assessment; its Mark buttons label its sessions, Approve a source… only fills
// the Settings form (nothing is saved by itself).
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Level, TypeBadges, Seg } from "../components.jsx";
import { Chart, themeVars, campaignTimelineOption, CELL_WORDS } from "../charts.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { patternMeta, reasonText, DISPOSITION_SHORT } from "../triage.js";
import { appendLine } from "../drafts.js";
import { settingsFields, SETTINGS_SAME, clearHistoryQuestion } from "../settingsform.js";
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
/**
 * Across days a cell can also be "not recorded" (state "unrecorded"): the history keeps a source IP's analysed days only from
 * its first flagged session on, so on an earlier day a run covered, whether it was analysed is not known (never "–").
 */
export const UNRECORDED_WORDS = "not recorded: the history keeps a source IP's analysed days only from its first flagged session on";
export const DAYS_TIMELINE_HELP = "?, dashed: not recorded (analysed days are kept only from a source IP's first flagged session on).";
/** A cell's words in the Table view (its title): CELL_WORDS and the "not recorded" state (UNRECORDED_WORDS, also the tooltip's). */
export const CELL_TITLES = { ...CELL_WORDS, unrecorded: UNRECORDED_WORDS };
export const SCHEDULED_HELP = "One source IP on 3 or more days, every session starting within 30 minutes of the same time of day (UTC): often a scheduled job.";
export const NEW_IN_RUN_HELP = "Every session of this campaign is from the last analysis.";
export const DAYS_SUB = "Flagged sessions of the analyses kept in this browser, linked across days by a shared rare external address, a CLUSTER "
  + "of one run, the same source IP and pattern, or near-identical sessions on the same baseline. Display only: a campaign changes no assessment. "
  + "Approved sources are left out.";
export const HISTORY_OFF = "Campaign history: off (Settings → Campaigns)";
/** The header line of a stored history a newer version wrote: this version neither reads nor changes it. */
export const HISTORY_NEWER_LINE = "Campaign history: on · written by a newer FortiPrint version, so it is not read or changed here "
  + "(Clear campaign history… starts a new one)";
/** The header's history line (spec 2.4). */
export function historyLine(h) {
  if (!h?.on) return HISTORY_OFF;
  if (h.newer) return HISTORY_NEWER_LINE;
  if (!h.days) return "Campaign history: on · nothing held yet";
  return `Campaign history: on · ${plural(h.days, "day")} held (${h.first} – ${h.last}, UTC data days) · ${plural(h.sessions, "flagged session")} · `
    + `${plural(h.approved, "approved session")} left out`;
}
/** Mark campaign as …: the question asked first. */
export const markQuestion = (n, id, label) => `Label all ${fmtNum(n)} session${n === 1 ? "" : "s"} of ${id} as ${label}?`;
const REVIEW_WORDS = [["true_positive", "true positive"], ["false_positive", "false positive"], ["expected", "expected"], ["unknown", "unknown"], ["not_reviewed", "not reviewed"]];

/** "2 true positive · 1 expected · 3 not reviewed" (the counts that are not 0). */
export const reviewedText = (r) => REVIEW_WORDS.filter(([k]) => r?.[k]).map(([k, w]) => `${fmtNum(r[k])} ${w}`).join(" · ") || "none";
const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;
const dayRange = (a, b) => (a === b ? a : `${a} → ${b}`);
/** "{n} flagged sessions from {k} source IPs over {d} days ({first} → {last} UTC)." */
const utcText = (t) => fmtTime(t).replace(/Z$/, "");
export const campaignSentence = (d) => `${plural(d.sessions_n, "flagged session")} from ${plural(d.sources.length, "source IP")} over `
  + `${plural(d.days.length, "day")} (${utcText(d.first)} → ${utcText(d.last)} UTC).`;
const cellText = (c) => (c.state === "flagged" ? String(c.n) : c.state === "analysed" ? "0" : c.state === "unrecorded" ? "?" : "–");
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
      {r.scheduled && <span class="fp-tag" title={SCHEDULED_HELP}>looks scheduled</span>}
      {r.routine_only && <span class="fp-tag" title={ROUTINE_ONLY_HELP}>one source, routine pattern</span>}
      {r.new_in_run && <span class="fp-tag" title={NEW_IN_RUN_HELP}>new in this run</span>}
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

/**
 * The timeline's option with the "not recorded" cells (across days) as a fourth series: campaignTimelineOption draws a run's
 * three states and leaves cells of another state out. Drawn with no fill, a dashed outline and "?", so it differs from "–"
 * (hatched) by more than colour; its words in the legend and the tooltip. The option as it was when no cell is one (or it
 * has no series: the rendered tests' stub).
 */
export function withUnrecorded(option, lanes, t) {
  const data = [];
  lanes.forEach((l, y) => l.cells.forEach((c, x) => { if (c.state === "unrecorded") data.push({ value: [x, y, 0], state: "unrecorded" }); }));
  if (!data.length || !Array.isArray(option?.series)) return option;
  const tip = option.tooltip.formatter;
  return {
    ...option,
    // the run's formatter gives the lane and the day of any cell (and no words for a state it does not know)
    tooltip: { ...option.tooltip, formatter: (p) => (p.data?.state === "unrecorded" ? `${tip(p)}${UNRECORDED_WORDS}` : tip(p)) },
    visualMap: { ...option.visualMap, seriesIndex: [...option.visualMap.seriesIndex, option.series.length] },
    series: [...option.series, {
      name: "not recorded", type: "heatmap", data, itemStyle: { color: t.surface, borderColor: t.text2, borderWidth: 1, borderType: "dashed", borderRadius: 3 },
      label: { show: true, fontSize: 11, color: t.text2, formatter: () => "?" }, emphasis: { itemStyle: { borderColor: t.text, borderWidth: 2 } },
    }],
  };
}

/** A timeline (its chart, or its Table view: the same cells as text). lanes: [{label, cells}]. */
/** The timeline's option with the days a baseline was rebuilt marked under their x-axis label (indices `at`). */
export function withRebuilt(option, at) {
  if (!at.size || !Array.isArray(option?.xAxis?.data)) return option;
  return { ...option, xAxis: { ...option.xAxis, data: option.xAxis.data.map((x, i) => (at.has(i) ? `${x}\nbaseline rebuilt` : x)) } };
}

function Timeline({ lanes, buckets, unit, label, onLane, tableView, rebuilt = [] }) {
  const t = tableView ? null : themeVars();
  if (!lanes.length || !buckets.length) return <p class="fp-muted fp-small">No time buckets.</p>;
  // the days a baseline was rebuilt (across days): marked on the x axis, and in the table's Day column
  const rebuiltAt = new Set(buckets.map((b, i) => (rebuilt.includes(fmtTime(b).slice(0, 10)) ? i : -1)).filter((i) => i >= 0));
  if (tableView) {
    const rows = buckets.map((b, i) => ({ b, i }));
    return (
      <DataTable rows={rows} rowKey={(r) => String(r.b)} sortable={false} maxHeight={360} label={`${label} (table)`} columns={[
        { key: "t", label: unit >= 86400 ? "Day (UTC)" : "Hour (UTC)", nowrap: true, render: (r) => fmtTime(r.b).slice(0, unit >= 86400 ? 10 : 16)
          + (rebuiltAt.has(r.i) ? " (baseline rebuilt)" : "") },
        ...lanes.map((l) => ({ key: l.label, label: l.label, num: true, render: (r) => {
          const c = l.cells[r.i];
          return <span title={CELL_TITLES[c.state]}>{cellText(c)}</span>;
        } })),
      ]} />
    );
  }
  const option = withRebuilt(withUnrecorded(campaignTimelineOption({ lanes, buckets, unit, t }), lanes, t), rebuiltAt);
  const unrecorded = lanes.some((l) => l.cells.some((c) => c.state === "unrecorded"));
  return (
    <Chart option={option} height={Math.max(140, 76 + 26 * lanes.length) + (rebuiltAt.size ? 14 : 0)}
           label={`${label}: ${lanes.length} lanes over ${buckets.length} ${unit >= 86400 ? "days" : "hours"}; a cell is flagged (its count), `
             + `analysed with none in this campaign (0)${unrecorded ? ", not recorded (?)" : ""} or – (no analysed session). The Table view lists the cells.`}
           onClick={(p) => { const l = lanes[p?.value?.[1]]; if (l && onLane) onLane(l); }} />
  );
}

/**
 * Open in Anomalies / Show in Threat IPs for a campaign: those views filter by a campaign of this run (R), so a campaign
 * across days (K) opens the in-run campaign that holds its sessions of this run, when there is one. {id, why}.
 */
export function inRunCampaignOf(d, run) {
  if (!d.id.startsWith("K")) return { id: d.id, why: null };
  const current = d.sessions.filter((x) => x.current).map((x) => x.session_id);
  if (!current.length) return { id: null, why: "None of its sessions is from the last analysis." };
  const ids = new Set(current.map((sid) => (run?.anomalies || []).find((a) => a.session_id === sid)?.campaign?.id ?? null));
  if (ids.size === 1 && !ids.has(null)) return { id: [...ids][0], why: null };
  return { id: null, why: "Its sessions of the last analysis are not one campaign of that run: open them from Member sessions." };
}

function Detail({ d, onClose, onMark }) {
  const { openSession, showAnomalies, showThreats, showGraph, run, status, drafts, setFocus, setTab, toast } = useContext(Ctx);
  const [tableView, setTableView] = useState(false);
  const [approveIp, setApproveIp] = useState(d.sources[0]);
  const days = d.unit >= 86400 && d.id.startsWith("K");
  const target = inRunCampaignOf(d, run);
  // Approve a source…: the line "{ip}, , " added to the Settings form's Approved sources (unsaved), and Settings opened there
  const approve = () => {
    const ip = d.sources.includes(approveIp) ? approveIp : d.sources[0];
    drafts.current.settings = appendLine(drafts.current.settings, settingsFields(status.cfg, status.settings), "approved_sources", `${ip}, , `, SETTINGS_SAME);
    setFocus((f) => ({ ...f, settingsField: "approved_sources" }));
    setTab("settings");
    toast(`Added ${ip} to Approved sources: fill in purpose and owner, then Save settings.`);
  };
  return (
    <Card title={`Campaign ${d.id}`} actions={<button class="fp-btn sm" type="button" onClick={onClose}>Close</button>}>
      {d.merged_from && <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>{d.merged_from} was merged into {d.id}.</p>}
      <p style={{ margin: "0 0 6px" }}>{campaignSentence(d)}</p>
      <p class="fp-small" style={{ margin: "0 0 8px" }}>
        Linked by: {d.linked_by.join("; ")}
        {d.cluster_only && <span class="fp-tag" title={CLUSTER_ONLY_HELP}>cluster only</span>}
        {d.scheduled && <span class="fp-tag" title={SCHEDULED_HELP}>looks scheduled</span>}
        {d.routine_only && <span class="fp-tag" title={ROUTINE_ONLY_HELP}>one source, routine pattern</span>}
      </p>
      <div class="fp-row" style={{ margin: "0 0 10px" }}>
        {showAnomalies && <button class="fp-btn sm" type="button" disabled={!target.id} title={target.why || undefined}
                                  onClick={() => showAnomalies({ campaign: target.id })}>Open in Anomalies</button>}
        {showThreats && <button class="fp-btn sm" type="button" disabled={!target.id} title={target.why || undefined}
                                onClick={() => showThreats({ campaign: target.id })}>Show in Threat IPs</button>}
        <button class="fp-btn sm" type="button" title={d.sources.length > 50 ? `The first 50 of ${fmtNum(d.sources.length)} source IPs` : undefined}
                onClick={() => showGraph(d.sources, { from: "Campaigns" })}>Show in network graph</button>
      </div>
      <div class="fp-row" style={{ margin: "0 0 10px" }}>
        <button class="fp-btn sm" type="button" onClick={() => onMark(d, "expected")}>Mark campaign as expected…</button>
        <button class="fp-btn sm" type="button" onClick={() => onMark(d, "false_positive")}>Mark campaign as false positive…</button>
        {d.sources.length > 1 && (
          <select class="fp-input" aria-label="Source IP to approve" value={approveIp} onChange={(e) => setApproveIp(e.target.value)} style={{ maxWidth: "190px" }}>
            {d.sources.map((ip) => <option key={ip} value={ip}>{ip}</option>)}
          </select>
        )}
        <button class="fp-btn sm" type="button" title="Opens Settings at Approved sources with this source IP added: fill in purpose and owner, then save"
                onClick={approve}>Approve a source…</button>
      </div>
      <h3>Source IPs over time
        <button class="fp-btn sm" type="button" style={{ marginLeft: "8px" }} aria-pressed={tableView ? "true" : "false"} onClick={() => setTableView(!tableView)}>{tableView ? "Chart view" : "Table view"}</button>
      </h3>
      {d.lanes_more > 0 && <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>The {fmtNum(d.lanes.length)} source IPs with the most member sessions.</p>}
      <Timeline lanes={d.lanes.map((l) => ({ label: l.ip, cells: l.cells }))} buckets={d.buckets} unit={d.unit} label={`Source IPs of ${d.id} over time`}
                tableView={tableView} rebuilt={d.rebuilt || []} />
      {d.lanes_more > 0 && <p class="fp-small fp-muted">and {plural(d.lanes_more, "more source IP", "more source IPs")} (see Member sessions)</p>}
      <h3>Member sessions</h3>
      {days && d.earlier > 0 && <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>Sessions of earlier runs read "earlier run": their details are not loaded any more.</p>}
      <DataTable rows={d.sessions} sortable={false} maxHeight={320} onRowClick={(r) => (r.current === false ? null : openSession(r.session_id))}
                 label={`Sessions of ${d.id}`} columns={[
        { key: "day", label: "Day (UTC)", nowrap: true, render: (r) => (r.current === false ? <span>{r.day} <span class="fp-tag" title="Not in the last analysis: its session cannot be opened">earlier run</span></span> : r.day) },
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
            <li key={i}>{l.words}: <span class="fp-mono">{l.a_entity}</span>{l.a_day ? ` (${l.a_day})` : ""} and <span class="fp-mono">{l.b_entity}</span>{l.b_day ? ` (${l.b_day})` : ""}
              {l.kind === "host_pattern" ? <span class="fp-muted"> ({patternMeta(l.key.split("|").pop()).name})</span>
                : l.kind === "similar" ? <span class="fp-muted"> (both with {patternMeta(l.key).name}; cosine {l.cos})</span> : null}</li>
          ))}
        </ul>
      ) : <p class="fp-small fp-muted">No link: one CLUSTER member, its other members are from approved sources.</p>}
      <dl class="fp-kv">
        <dt>Concurrency</dt><dd>{d.concurrency ? `${plural(d.concurrency.sources, "source IP")} active in one hour at most (${utcText(d.concurrency.hour).slice(0, 16)} UTC)` : "–"}</dd>
        {days && <><dt>Baseline rebuilt</dt><dd>{d.rebuilt?.length ? `${d.rebuilt.join(", ")}: similarity links do not cross a rebuild; exact links do` : "not within this campaign"}</dd></>}
        {days && <><dt>Looks scheduled</dt><dd>{d.scheduled ? SCHEDULED_HELP : "no"}</dd></>}
        <dt>Approved sources</dt><dd>{days ? (d.approved_left_out ? `${plural(d.approved_left_out, "flagged session")} from approved sources left out of linking in the history` : "none left out in the history")
          : d.approved_left_out ? `${plural(d.approved_left_out, "flagged session")} from approved sources left out of linking in this run` : "none left out in this run"}</dd>
        <dt>Intel</dt><dd>{d.intel.reason ? <span>– <span class="fp-muted">({reasonText(d.intel.reason)})</span></span> : d.intel.keys.length ? d.intel.keys.join(", ") : "none"}</dd>
      </dl>
    </Card>
  );
}

export function CampaignsView() {
  const { engine, run, status, dispositions, refreshDispositions, focus, setFocus, setTab, toast, refuseBusy } = useContext(Ctx);
  const historyOn = status?.settings?.campaignHistory !== false;
  const [scope, setScope] = useState(historyOn ? "days" : "run");
  const [got, setData] = useState(null);
  const [sel, setSel] = useState(null);
  const [sort, setSort] = useState(null); // null: the default order (the worker's)
  const [hideReviewed, setHideReviewed] = useState(false);
  const [showClusterOnly, setShowClusterOnly] = useState(false);
  const [tableView, setTableView] = useState(false);
  const [reload, setReload] = useState(0);
  // without a run there is nothing for "This run": Across days is shown (and This run disabled), never a page without the switch
  const sc = historyOn ? (run ? scope : "days") : "run";

  // "show campaign" from another view: its detail, once (a K id across days, an R id in this run)
  useEffect(() => {
    if (!focus.campaign) return;
    if (historyOn) setScope(focus.campaign.startsWith("K") ? "days" : "run");
    setSel(focus.campaign);
    setFocus((f) => ({ ...f, campaign: null }));
  }, [focus.campaign]);
  useEffect(() => {
    if (!run && sc === "run") { setData(null); return undefined; }
    let alive = true;
    engine.call("campaigns", { scope: sc, id: sel, showClusterOnly })
      .then((d) => alive && setData({ ...d, asked: sel, scope: sc }), (e) => { if (alive) { setData(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [run?.at, sel, dispositions, sc, showClusterOnly, reload, status?.cfg]);
  // the answer for the scope shown: until the other scope's answer comes (Across days ↔ This run), "Loading…", never the
  // other scope's campaigns under this scope's title (a K id under "Campaigns in this run" opened nothing; review WP11-F2)
  const data = got && got.scope === sc ? got : null;
  const rows = useMemo(() => {
    const all = (data?.rows || []).filter((r) => !hideReviewed || !r.dimmed);
    return sortCampaignRows(all, sort);
  }, [data, sort, hideReviewed]);
  const choose = (v) => { setScope(v); setSel(null); setSort(null); };
  const clear = async () => {
    if (refuseBusy()) return;
    if (!confirm(clearHistoryQuestion(data?.history || {}))) return;
    try { await engine.call("clear", { what: "campaigns" }); } catch (e) { toast(e.message, "error"); return; }
    setSel(null);
    setReload((n) => n + 1);
    toast("Campaign history cleared");
  };
  const mark = async (d, label) => {
    const words = label === "expected" ? "expected" : "false positive";
    if (!confirm(markQuestion(d.sessions_n, d.id, words))) return;
    try {
      const r = await engine.call("setCampaignDisposition", { id: d.id, label });
      await refreshDispositions();
      toast(`${plural(r.sessions, "session")} of ${d.id} labelled ${words}`);
    } catch (e) { toast(e.message, "error"); }
  };

  if (!run && !(sc === "days" && (data?.flagged || data?.history?.newer))) {
    if (sc === "days" && !data) return <div class="fp-muted" role="status">Loading…</div>;
    return status?.baseline?.sessions ? <Empty title="No detection run yet">No detection run yet: load data and Analyse on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>
      : <Empty title="No baseline yet">Build a baseline first. Open <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  }
  if (!data) return <div class="fp-muted" role="status">Loading…</div>;
  const h = data.history || { on: false };
  const days = sc === "days";
  const seg = historyOn && <Seg value={sc} onChange={choose} options={[["days", "Across days"],
    ["run", "This run", run ? undefined : { disabled: true, title: "No detection run yet: load data and Analyse on Data & baseline." }]]} />;
  const head = (
    <>
      <p class={`fp-small${h.newer ? " fp-warntext" : ""}`} role="status" style={{ margin: "0 0 4px" }}>{historyLine(h)}.</p>
      {h.on && h.missing && <p class="fp-small fp-warntext" style={{ margin: "0 0 4px" }}>The history does not hold the last analysis: {h.missing}.</p>}
    </>
  );
  const actions = (
    <span class="fp-row" style={{ gap: "6px" }}>
      {seg}
      {historyOn && <button class="fp-btn sm" type="button" onClick={clear}>Clear campaign history…</button>}
    </span>
  );
  if (!days && data.age) {
    return (
      <Card title="Campaigns" sub={CAMPAIGNS_SUB} actions={actions}>
        {head}
        <p class="fp-warntext" role="status">Campaigns in this run: – ({reasonText(data.age)}).</p>
      </Card>
    );
  }
  if (!data.flagged) {
    return (
      <Card title={days ? "Campaigns across days" : "Campaigns: this run"} sub={days ? DAYS_SUB : CAMPAIGNS_SUB} actions={actions}>
        {head}
        {!(days && h.newer) && <p class="fp-muted">{days ? "No flagged sessions are kept yet: each analysis adds its flagged sessions." : "No flagged sessions, so no campaigns."}</p>}
      </Card>
    );
  }
  const d = data.detail && (data.detail.id === sel || data.detail.merged_from === sel) ? data.detail : null;
  const tl = data.timeline;
  const laneRows = new Map((data.rows || []).map((r) => [r.id, r]));
  const lanes = (tl?.lanes || []).map((l) => ({ label: l.id, cells: l.cells, row: laneRows.get(l.id) }));
  const runLine = days ? null : `${plural(data.flagged, "flagged session")} in this run · `
    + `${plural(data.approved_left_out, "approved session")} left out · ${plural(data.rows.length, "campaign")}`
    + `${data.cluster_only ? ` (${fmtNum(data.cluster_only)} cluster only)` : ""}`;
  const title = days ? "Campaigns across days" : "Campaigns in this run";
  return (
    <div class="fp-grid">
      <Card title={days ? "Campaigns: across days" : "Campaigns: this run"} sub={days ? DAYS_SUB : CAMPAIGNS_SUB}
            actions={<span class="fp-row" style={{ gap: "6px" }}>{actions}
              {lanes.length > 0 && <button class="fp-btn sm" type="button" aria-pressed={tableView ? "true" : "false"} onClick={() => setTableView(!tableView)}>{tableView ? "Chart view" : "Table view"}</button>}</span>}>
        {head}
        {runLine && <p class="fp-small" style={{ margin: "0 0 8px" }}>{runLine}.</p>}
        {!days && data.similar_skipped > 0 && <p class="fp-small fp-warntext" style={{ margin: "0 0 8px" }}>{similarSkippedText(data.similar_skipped, data.similar_max)}</p>}
        {lanes.length > 0 ? <>
          <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>{`${lanes.length === 1 ? "The campaign" : `The first ${fmtNum(lanes.length)} campaigns of the list's default order`}, by ${tl.unit >= 86400 ? "UTC day" : "hour (UTC)"}: `
            + `${TIMELINE_HELP}${days ? ` ${DAYS_TIMELINE_HELP}` : ""} Click a lane to open the campaign.`}</p>
          <Timeline lanes={lanes} buckets={tl.buckets} unit={tl.unit} label="Campaigns over time" tableView={tableView} onLane={(l) => setSel(l.label)} rebuilt={tl.rebuilt || []} />
          {tl.more > 0 && <p class="fp-small fp-muted">and {fmtNum(tl.more)} more in the list</p>}
          {(tl.rebuilt || []).length > 0 && <p class="fp-small fp-muted">Baseline rebuilt: {tl.rebuilt.join(", ")}. Similarity links do not cross a rebuild; exact links do.</p>}
        </> : <p class="fp-muted">{days
          ? `No campaigns across days${data.cluster_only && !showClusterOnly ? " (cluster-only groups are hidden)" : ""}: no flagged sessions kept share an indicative address, a source IP and pattern, or a similar session.`
          : `No campaigns: no two flagged sessions share a CLUSTER, an indicative address, or a source IP and pattern${data.similar_skipped > 0 ? " (similar sessions were not compared)" : ", and none is similar enough"}.`}</p>}
      </Card>
      {d && <Detail key={`${d.id}|${run?.at}|${sc}`} d={d} onClose={() => setSel(null)} onMark={mark} />}
      {sel && !d && data.asked === sel && data.detail === null && <p class="fp-small fp-muted" role="status">{sel} is not a campaign {days ? "of the history" : "of this run"}.</p>}
      {(data.rows.length > 0 || (days && data.cluster_only > 0)) && (
        <Card title={title}>
          <div class="fp-row" style={{ marginBottom: "8px" }}>
            <label class="fp-check"><input type="checkbox" checked={hideReviewed} onChange={(e) => setHideReviewed(e.target.checked)} /> {HIDE_REVIEWED}</label>
            {days && <label class="fp-check" title={CLUSTER_ONLY_HELP}><input type="checkbox" checked={showClusterOnly} onChange={(e) => setShowClusterOnly(e.target.checked)} /> Show cluster-only groups ({fmtNum(data.cluster_only)})</label>}
          </div>
          <DataTable rows={rows} rowKey={(r) => r.id} columns={listColumns()} selectedKey={sel} sort={sort} onSort={setSort} maxHeight={480}
                     onRowClick={(r) => setSel(r.id)} label={title} />
        </Card>
      )}
    </div>
  );
}
