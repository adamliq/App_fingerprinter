// The Threat IPs tab (spec 2.2; user answer 4): one row per source IP of the last run, internal and (with Settings ->
// Sources "all") external, plus hosts that contacted a listed address outside an analysed session; nine tiles, two activity
// charts, the source table (worker-built pages of 500, sorted in the worker) with a panel per source IP, and the listed and
// rare addresses. Every figure comes from the worker (src/worker/threats.js through the threat RPCs, all quick calls); the
// page only shows them. Each answer carries the run's time (`at`): an answer of another run is dropped.
import { useContext, useEffect, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Seg, Tile, Level, Score, TypeBadges, IntelBadge, useSplitPanel, BLOCKED_HELP } from "../components.jsx";
import { Chart, threatActivityOption, sourceActivityOption } from "../charts.jsx";
import { campaignPhrase } from "../../engine/campaigns.js";
import { fmtNum, fmtTime, fmtBytes, fmtDur, download } from "../format.js";
import {
  threatsLimits, THREAT_SHOW, THREAT_SCOPES, THREATS_EMPTY, ADDRESSES_SUB, AI_UNKNOWN, SOURCES_INTERNAL_NOTE, SOURCES_MIXED_NOTE,
  BASELINE_INTERNAL_NOTE, contactOnlyText, filteredNote, learnedNote, learnedListedNote, baselineText, threatReasonText, changeText, changeRuleText,
  sharePct, patternMeta, attackOf, ceilingText, runAge, NOT_FLAGGED_TITLE, EXEC_SHORT, DISPOSITION_LABEL, LEVEL_ORDER,
  notListedText, intelCoverage, listingText, strengthText, greyNotesText,
} from "../triage.js";

const PAGE = 500;
const Dash = ({ title }) => <span class="fp-muted" title={title}>–</span>;
const NotFlagged = ({ children = "not flagged" }) => <span class="fp-notflagged" title={NOT_FLAGGED_TITLE}>{children}</span>;
const pl = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;
const stamp = (at) => new Date(at).toISOString().slice(0, 16).replace(/[-:T]/g, "");
// fmtTime's "2026-12-10 08:41:00Z" as two unbreakable parts, so a narrow column puts the time under the date
const DateTime = ({ t }) => {
  const text = fmtTime(t), i = text.indexOf(" ");
  return i < 0 ? text : <><span class="fp-nw">{text.slice(0, i)}</span> <span class="fp-nw">{text.slice(i + 1)}</span></>;
};
// a panel bucket's length in words (threats.js panelStep: 60 s ... 1 day, doubling beyond)
const stepText = (s) => (s === 60 ? "minute" : s < 3600 ? `${s / 60} minutes` : s === 3600 ? "hour" : s === 86400 ? "day" : s % 86400 === 0 ? `${s / 86400} days` : `${s / 3600} hours`);
const chipText = (c) => (c.kind === "pattern" ? `pattern ${patternMeta(c.key).name}` : c.kind === "campaign" ? `campaign ${c.id}`
  : c.kind === "source" ? `source IP ${c.ip}` : `contacted ${c.address}`);
const chipKey = (c) => `${c.kind}:${c.key ?? c.id ?? c.ip ?? c.address}`;
// a chip added (pattern, campaign, contacted): it replaces the "source IP" chip of a source opened from another view, which
// keeps one row only
const withChip = (cs, chip) => [...cs.filter((c) => c.kind !== "source" && chipKey(c) !== chipKey(chip)), chip];

// ------------------------------------------------------------------ tiles
/** A tile's value: its number, or "–" with its reason (never a 0 for what was not counted). */
const tileValue = (x, f = fmtNum) => (x?.value === null || x?.value === undefined ? "–" : f(x.value));
const reasonNote = (x) => threatReasonText(x?.reason);

function Tiles({ summary, show, setShow, onRare, setTab }) {
  const t = summary.tiles, ch = summary.change?.shown ? summary.change : null;
  const withChange = (note, key) => (ch ? [note, changeText(ch[key])].filter(Boolean).join(" · ") : note);
  const pick = (v) => () => setShow(show === v ? "flagged_or_intel" : v);
  const off = (x) => x?.value === null || x?.value === undefined;
  const src = t.sources, ls = t.likely_suspected, nw = t.new, fl = t.flows, bs = t.blocked_share, lsb = t.likely_suspected_blocked;
  const intel = t.intel, pnf = t.patterns_not_flagged, rare = t.rare_peers;
  const srcNote = off(src) ? reasonNote(src) : withChange([src.external === null ? "external not loaded" : `${fmtNum(src.external)} external`,
    src.contact_only ? `+${fmtNum(src.contact_only)} with listed contacts only` : ""].filter(Boolean).join(" · "), "sources");
  const lsNote = off(ls) ? reasonNote(ls) : withChange(`${fmtNum(ls.likely)} likely (firewall-only) · ${fmtNum(ls.suspected)} suspected · `
    + `${fmtNum(ls.possible)} possible · ${fmtNum(ls.flagged)} flagged`, "likely_suspected");
  const newNote = off(nw) ? reasonNote(nw) : [`returning ${fmtNum(nw.returning)} · thin history ${fmtNum(nw.thin_history)} · new in a known /24 ${fmtNum(nw.new_in_known_net)}`,
    nw.out_of_scope ? `${fmtNum(nw.out_of_scope)} outside the baseline's scope (not counted)` : ""].filter(Boolean).join(" · ");
  const flNote = off(fl) ? reasonNote(fl) : withChange(`+${fmtNum(fl.after_window)} after the window (counted, not analysed)`, "flows");
  const bsNote = bs?.reason === "sources_internal" ? reasonNote(bs) : !bs?.blocked ? "no blocked flows: denied traffic may not be logged" : `${pl(bs.blocked, "blocked flow")}`;
  const lsbNote = off(lsb) ? reasonNote(lsb)
    : `${fmtNum(lsb.permitted_after_block)} then had a new permitted service in the same session · a deny is a standing rule, not a reaction`;
  const pnfNote = off(pnf) ? reasonNote(pnf) : `+${fmtNum(pnf.routine)} first admin or database port access (routine) · ${fmtNum(pnf.approved)} approved sources left out`;
  const rareNote = off(rare) ? reasonNote(rare) : `${fmtNum(rare.unflagged)} unflagged source IPs also had one (not anomalies)`;
  return (
    <div class="fp-tiles fp-threat-tiles">
      <Tile label="Source IPs" value={tileValue(src)} note={srcNote} onClick={off(src) ? undefined : pick("all")} pressed={show === "all"} />
      <Tile label="Likely or suspected" value={tileValue(ls)} note={lsNote} onClick={off(ls) ? undefined : pick("likely_suspected")} pressed={show === "likely_suspected"} />
      <Tile label="New vs baseline" value={tileValue(nw)} note={newNote} onClick={off(nw) ? undefined : pick("new")} pressed={show === "new"} />
      <Tile label="Analysed flows" value={off(fl) ? "–" : `${fl.at_least ? "at least " : ""}${fmtNum(fl.value)}`} note={flNote} />
      <Tile label="Blocked share" value={bs?.value === null || bs?.value === undefined ? "–" : sharePct(bs.value)} note={bsNote}
            title={bs?.value === null && bs?.reason !== "sources_internal" ? threatReasonText("no_flows") : BLOCKED_HELP} />
      <Tile label="Likely or suspected with blocked flows" value={tileValue(lsb)} note={lsbNote} />
      {intel?.reason === "off"
        // every intel source off: "off", with the way to turn one on (no button: the tile holds a link)
        ? <Tile label="Threat intel" value="off" note={<>threat intel is off: <button type="button" class="fp-link" onClick={() => setTab("settings")}>Settings</button></>} />
        : <Tile label="Threat intel" value={tileValue(intel)} onClick={off(intel) ? undefined : pick("intel")} pressed={show === "intel"}
                note={off(intel) ? reasonNote(intel) : [`${fmtNum(intel.attempted)} attempted only`, `${fmtNum(intel.listed_sources)} listed source IPs`,
                  `${fmtNum(intel.common)} common addresses not counted`, intel.coverage === "whole_load" ? "whole load" : "analysed sessions"].join(" · ")} />}
      <Tile label="Patterns, not flagged" value={tileValue(pnf)} note={pnfNote} onClick={off(pnf) ? undefined : pick("patterns_not_flagged")} pressed={show === "patterns_not_flagged"} />
      <Tile label="Rare external peers" value={tileValue(rare)} note={rareNote} onClick={off(rare) ? undefined : onRare} />
    </div>
  );
}

// ------------------------------------------------------------------ activity charts
const bucketTime = (t, unit) => new Date(t * 1000).toISOString().slice(0, unit >= 86400 ? 10 : 16).replace("T", " ");
function ActivityCard({ title, kind, summary }) {
  const [table, setTable] = useState(false);
  const series = summary.series;
  const sub = [kind === "sources" ? "Active source IPs (bars) and likely or suspected source IPs (line, right axis), per "
    : "Analysed flows and blocked flows by session start, per ", series?.unit >= 86400 ? "UTC day." : "hour (UTC)."].join("");
  const label = kind === "sources" ? `Source IPs over time: active source IPs and likely or suspected source IPs per ${series?.unit >= 86400 ? "day" : "hour"}. The Table view lists the numbers.`
    : `Flows over time: analysed and blocked flows per ${series?.unit >= 86400 ? "day" : "hour"} of session start. The Table view lists the numbers.`;
  const cols = kind === "sources"
    ? [["sources", "Active source IPs"], ["likely_suspected", "Likely or suspected"]]
    : [["flows", "Analysed flows"], ["blocked", "Blocked flows"]];
  return (
    <Card title={title} sub={`${sub} ${changeRuleText(summary.change)}`}
          actions={<Seg value={table ? "table" : "chart"} options={[["chart", "Chart"], ["table", "Table"]]} onChange={(v) => setTable(v === "table")} />}>
      {!series?.buckets?.length ? <div class="fp-muted">No analysed session in this scope.</div> : table ? (
        <DataTable rows={series.buckets} rowKey={(b) => b.t} maxHeight={260} label={`${title} (table)`} columns={[
          { key: "t", label: `${series.unit >= 86400 ? "Day" : "Hour"} (UTC)`, nowrap: true, render: (b) => bucketTime(b.t, series.unit) },
          ...cols.map(([k, l]) => ({ key: k, label: l, num: true, render: (b) => fmtNum(b[k]) })),
        ]} />
      ) : <Chart height={240} label={label} option={threatActivityOption({ series, change: summary.change, kind })} />}
    </Card>
  );
}

// ------------------------------------------------------------------ source table
/**
 * Whether the patterns of a source's unflagged sessions are unknown: a run made before 0.5.0 did not record them
 * (patterns_not_flagged null) and the source has an unflagged session. "–" with the reason, never "none".
 */
const unrecordedNotFlagged = (r) => r.patterns_not_flagged === null && !r.contact_only && r.sessions > r.anomalies;

function PatternsCell({ r, age }) {
  const flagged = r.patterns || [], nf = r.patterns_not_flagged;
  const names = (keys) => keys.map((k) => patternMeta(k).name).join(", ");
  const parts = [];
  const unknown = unrecordedNotFlagged(r);
  if (flagged.length) {
    parts.push(<span class="fp-block" key="f">{flagged.slice(0, 2).map((k, i) => {
      const id = attackOf(patternMeta(k).attack).id;
      return <span key={k}>{i ? ", " : ""}{patternMeta(k).name}{id && <span class="fp-muted fp-small"> {id} (possible)</span>}</span>;
    })}{flagged.length > 2 && <span class="fp-muted" title={names(flagged.slice(2))}> +{flagged.length - 2}</span>}</span>);
  }
  if (nf?.length) {
    parts.push(<span class="fp-block fp-small" key="n"><NotFlagged>not flagged: {names(nf.slice(0, 2))}</NotFlagged>
      {nf.length > 2 && <span class="fp-muted" title={names(nf.slice(2))}> +{nf.length - 2}</span>}</span>);
  } else if (unknown && r.anomalies > 0) {
    // a flagged source of a run made before 0.5.0: its unflagged sessions' patterns were not recorded
    parts.push(<span class="fp-block fp-small" key="n"><NotFlagged>not flagged:</NotFlagged> <Dash title={threatReasonText(age || "before_050")} /></span>);
  }
  // the table's column is as narrow as its content allows (the split layout's min-content, as Anomalies'): fp-assess keeps
  // the names at 13em or more, never a word per line
  if (parts.length) return <span class="fp-assess">{parts}</span>;
  // an unflagged source of a run made before 0.5.0: no record of its sessions' patterns
  if (unknown) return <Dash title={threatReasonText(age || "before_050")} />;
  return <span class="fp-muted">none</span>;
}

function SourceTags({ r }) {
  const ap = r.tags?.approved_source, role = r.tags?.asset_role;
  return (
    <>
      {r.external && <span class="fp-tag">external</span>}
      {ap && <span class="fp-tag" title={`Approved source: ${ap.purpose}, owner ${ap.owner}. Still scored.`}>approved source</span>}
      {role && <span class="fp-tag" title={`Asset role (${role.cidr})`}>{role.role}</span>}
    </>
  );
}

/**
 * The Intel cell (spec 2.2 States, 3.10): the listed addresses of the row's hits (the worker's intel_cell: at most 3, usable
 * first) with their badge ("listed", "listed, blocked", grey "listed (shared | common: {n} hosts | ignored | range)"), then
 * "+N more"; "not listed" (whole load) or "not listed (analysed sessions)"; "–" with the reason when not looked up.
 */
function IntelCell({ r, age, intelReason }) {
  const i = r.intel;
  if (!i || !(i.rank >= 0)) return <Dash title={threatReasonText(age === "before_040" ? age : intelReason || "before_050")} />;
  if (i.rank === 0 || !r.intel_cell?.listed?.length) return <span class="fp-muted">{notListedText(i.coverage)}</span>;
  const c = r.intel_cell;
  return (
    <span>
      {c.listed.map((x) => (
        <span class="fp-block fp-nw" key={x.addr}>
          <IntelBadge state={x.usable ? (x.outcome === "permitted" ? "listed" : "listed_blocked") : "grey"} label={x.label} refKey={x.key} notes={x.notes}
                      common={x.notes.includes("common") ? c.common_hosts : null} />
          {" "}<span class="fp-mono fp-small">{x.addr}</span>
        </span>))}
      {c.more > 0 && <span class="fp-block fp-small fp-muted">+{fmtNum(c.more)} more</span>}
    </span>
  );
}

function sourceColumns({ external, age, intelOn = true, intelReason = null }) {
  // (External: eleven columns beside the panel at 1600 px, so a long level such as "Unknown: insufficient evidence" wraps)
  const level = { key: "level", label: "Level", render: (r) => (r.contact_only ? <span class="fp-muted">no analysed session</span>
    : r.anomalies > 0 ? (r.level ? <span class={external ? undefined : "fp-nw"}><Level level={r.level} /></span> : <Dash title={threatReasonText(age || "before_040")} />) : <NotFlagged />) };
  const score = { key: "score", label: "Score", num: true, render: (r) => (r.anomalies > 0 && Number.isFinite(r.score) ? <Score score={r.score} /> : "") };
  // External: no Intel column (twelve columns beside the panel were 57 px wider than the table's box at 1600 px, measured by
  // npm run check:layout); a listed contact shows under the address instead, and the coverage line says what was matched
  const ip = { key: "ip", label: "Source IP", render: (r) => <span><span class="fp-mono">{r.ip}</span><SourceTags r={r} />
    {external && intelOn && r.intel?.rank > 0 && r.intel_cell?.listed?.length > 0 && <span class="fp-block" data-intel-in-ip><IntelCell r={r} age={age} intelReason={intelReason} /></span>}</span> };
  // a contact-only row has no analysed session: no pattern match and no flagged session (words: "–" is for what was not
  // looked up or is not available, spec 2.1)
  const noSession = <span class="fp-muted" title="no analysed session">none</span>;
  const patterns = { key: "patterns", label: "Patterns", render: (r) => (r.contact_only ? noSession : <PatternsCell r={r} age={age} />) };
  const flagged = { key: "flagged", label: "Flagged", render: (r) => (r.contact_only ? noSession :
    <span title="anomalies / sessions">
      <span class="fp-nw">{fmtNum(r.anomalies)} / {fmtNum(r.sessions)}</span>
      {(r.outliers > 0 || r.clusters > 0) && <span class="fp-block"><TypeBadges types={[...(r.outliers ? ["OUTLIER"] : []), ...(r.clusters ? ["CLUSTER"] : [])]} /></span>}
    </span>) };
  const baseline = { key: "baseline", label: "Baseline", render: (r) => (r.baseline ? <span title={`${pl(r.baseline.sessions, "session")} in the baseline at detection`}>{baselineText(r.baseline.class, r.ip)}</span>
    : <Dash title={threatReasonText(age || "before_050")} />) };
  // the Intel column (spec 2.2): hidden when every intel source is off (tile 7 reads "off")
  const intel = intelOn ? [{ key: "intel", label: "Intel", render: (r) => <IntelCell r={r} age={age} intelReason={intelReason} /> }] : [];
  if (!external) {
    return [level, score, ip, patterns, ...intel, flagged,
      { key: "flows", label: "Flows", num: true, render: (r) => (r.contact_only ? <span class="fp-muted">0 analysed</span>
        : <span>{fmtNum(r.flows)}{r.after_window > 0 && <span class="fp-block fp-small fp-muted">+{fmtNum(r.after_window)} after</span>}</span>) },
      { key: "blocked_share", label: "Blocked share", num: true, title: BLOCKED_HELP,
        render: (r) => (r.blocked_share === null || r.blocked_share === undefined ? <Dash title={threatReasonText("no_flows")} /> : sharePct(r.blocked_share)) },
      baseline];
  }
  // the External scope (user answer 4): what fits inbound traffic
  const none = (r, f) => (r.contact_only ? <span class="fp-muted">0 analysed</span> : f(r));
  return [level, score, ip, patterns, flagged,
    { key: "permitted", label: "Permitted / blocked", num: true, title: BLOCKED_HELP, render: (r) => none(r, (x) => `${fmtNum(x.permitted)} / ${fmtNum(x.blocked)}`) },
    { key: "after_block", label: "After a block", num: true, title: "Permitted flows to a new service after a fully blocked attempt in the same session",
      render: (r) => none(r, (x) => fmtNum(x.permitted_after_block?.flows ?? 0)) },
    { key: "targets", label: "Internal targets", num: true, render: (r) => none(r, (x) => fmtNum(x.peers_int)) },
    { key: "services", label: "Services", num: true, render: (r) => none(r, (x) => fmtNum(x.services)) },
    // each date-time on one line (fp-nw): the table is drawn at its narrowest beside the panel, where a date-time broken at
    // every space made each row five lines tall
    { key: "seen", label: "Seen (UTC)", render: (r) => (Number.isFinite(r.first) ? <span><span class="fp-block fp-nw"><DateTime t={r.first} /></span>
      <span class="fp-block fp-muted fp-nw">to <DateTime t={r.last} /></span></span> : <span class="fp-muted">no analysed session</span>) },
    baseline];
}

// the keys of the source table's columns, per scope (internal and All, or External): a sort by a column the table does not
// show is not used (spec 2.2: a header sorts; the External columns are not in the other scopes, and the reverse)
const COLUMN_KEYS = new Map();
const columnKeys = (external) => {
  if (!COLUMN_KEYS.has(external)) COLUMN_KEYS.set(external, new Set(sourceColumns({ external, age: null }).map((c) => c.key)));
  return COLUMN_KEYS.get(external);
};

// ------------------------------------------------------------------ the panel
const searchLink = (env, spl, earliest, latest, text, title) => (env?.inSplunk && spl
  ? <a class="fp-btn sm" href={env.searchUrl(spl, earliest, latest)} target="_blank" rel="noopener" title={title}>{text}</a> : null);
const roleText = (h) => (h.dir === "in" ? "listed source (inbound)" : "listed destination");
const outcomeText = (h) => (h.outcome === "permitted" ? (h.rcvd > 0 ? `permitted, ${fmtBytes(h.rcvd)} received` : "permitted, nothing received") : "blocked");
const windowText = (w) => (w === "both" ? "analysed sessions and whole load" : w === "range" ? "whole load" : "analysed sessions");

function HitLine({ h, env }) {
  const grey = greyNotesText(["shared", "common", "ignored", "range"].filter((k) => h[k]), h.common_sources);
  const listing = listingText(h.label, h.key), strength = strengthText(h);
  return (
    <div class="fp-small" style={{ margin: "2px 0" }}>
      <span class="fp-mono">{h.addr}</span> <span class="fp-muted">({roleText(h)}, peer <span class="fp-mono">{h.peer}</span>)</span>: {outcomeText(h)},
      {" "}{pl(h.flows || 0, "flow")}, {fmtNum(h.blocked || 0)} blocked, {fmtTime(h.first)} – {fmtTime(h.last)}, {windowText(h.window)}
      {listing && <span> · {listing}{strength && ` (${strength})`}</span>}
      {grey && <span class="fp-muted"> ({grey}: not scored)</span>}
      {" "}{searchLink(env, h.spl, Number.isFinite(h.first) ? Math.floor(h.first) - 60 : undefined, Number.isFinite(h.last) ? Math.ceil(h.last) + 60 : undefined, "Events in Search", `Raw events between ${h.peer} and ${h.addr}`)}
    </div>
  );
}

function ActivityPanel({ d }) {
  const [table, setTable] = useState(false);
  const a = d.activity;
  if (!a?.buckets?.length) return null;
  const csv = () => download(`fortiprint-source-${d.row.ip.replace(/[^\w.:-]/g, "_")}-activity.csv`,
    ["start_utc,sessions_started,sessions_active,flagged_active,flows,blocked",
     ...a.buckets.map((b) => [new Date(b.t * 1000).toISOString(), b.started, b.active, b.flagged, b.flows, b.blocked].join(","))].join("\n"), "text/csv");
  return (
    <>
      <div class="fp-card-head" style={{ marginTop: "12px" }}>
        <h3 style={{ margin: 0 }}>Activity <span class="fp-muted fp-small">(per {stepText(a.step)}, UTC)</span></h3>
        <div class="fp-row">
          <Seg value={table ? "table" : "chart"} options={[["chart", "Chart"], ["table", "Table"]]} onChange={(v) => setTable(v === "table")} />
          <button class="fp-btn sm" type="button" onClick={csv}>CSV</button>
        </div>
      </div>
      {table ? (
        <DataTable rows={a.buckets} rowKey={(b) => b.t} maxHeight={240} label={`Activity of ${d.row.ip}`} columns={[
          { key: "t", label: "Start (UTC)", nowrap: true, render: (b) => fmtTime(b.t) },
          { key: "started", label: "Started", num: true }, { key: "active", label: "Active", num: true },
          { key: "flagged", label: "Flagged", num: true }, { key: "flows", label: "Flows", num: true, render: (b) => fmtNum(b.flows) },
          { key: "blocked", label: "Blocked", num: true, render: (b) => fmtNum(b.blocked) },
        ]} />
      ) : <>
        <Chart height={200} label={`Activity of ${d.row.ip}: sessions started, flagged sessions active and flows per ${stepText(a.step)}. The Table view lists the numbers.`}
               option={sourceActivityOption({ activity: a, firstFlagged: d.row.first_flagged, firstListed: d.first_listed })} />
        {(Number.isFinite(d.row.first_flagged) || Number.isFinite(d.first_listed)) && <div class="fp-legend fp-chart-key">
          {Number.isFinite(d.row.first_flagged) && <span class="k"><span class="sw line" aria-hidden="true" />first flagged {fmtTime(d.row.first_flagged)}</span>}
          {Number.isFinite(d.first_listed) && <span class="k"><span class="sw line dashed" aria-hidden="true" />first listed contact {fmtTime(d.first_listed)}</span>}
        </div>}
      </>}
    </>
  );
}

/** A campaign id's line in the panel (spec 2.6, WP4): "R2: 4 source IPs share 185.220.101.47", from the run's members. */
export function campaignLineOf(run, id) {
  const a = (run?.anomalies || []).find((x) => x?.campaign?.id === id);
  return a ? `${id}: ${campaignPhrase(a.campaign)}` : id;
}

function ThreatPanel({ d, age, intelTile }) {
  const { env, run, status, openSession, showGraph, showDestinations, showCampaign } = useContext(Ctx);
  const r = d.row, contactOnly = r.contact_only;
  const ls = r.anomalies > 0 && (r.level === "likely" || r.level === "suspected");
  const pab = r.permitted_after_block;
  const flaggedPatterns = r.patterns || [], nf = r.patterns_not_flagged;
  const exec = r.exec ? Object.entries(r.exec).filter(([, n]) => n > 0) : [];
  const disp = Object.entries(r.dispositions || {}).filter(([, n]) => n > 0);
  const minFlows = status?.cfg?.min_flows ?? 5;
  return (
    <div>
      <div class="fp-card-head">
        <h2 class="fp-mono" style={{ fontSize: "13.5px" }} tabIndex={-1}>{r.ip}</h2>
        <div class="fp-row">
          {!contactOnly && showGraph && <button class="fp-btn sm" type="button" onClick={() => showGraph(r.ip)}>Show in network graph</button>}
          {!contactOnly && showDestinations && <button class="fp-btn sm" type="button" onClick={() => showDestinations(`src:${r.ip}`)}>Its destinations</button>}
          {!contactOnly && searchLink(env, d.spl, Math.floor(r.first) - 60, Math.ceil(r.last) + 60, "Events in Search", "Raw events of this source IP over its sessions")}
          {!contactOnly && searchLink(env, d.spl, "-7d@d", "now", "Events in Search, last 7 days")}
        </div>
      </div>
      <div style={{ margin: "0 0 8px" }}><SourceTags r={r} />{r.tags?.approved_source && <span class="fp-small fp-muted"> {r.tags.approved_source.purpose}, owner {r.tags.approved_source.owner}</span>}</div>
      {contactOnly && <p class="fp-small">{contactOnlyText(minFlows)}</p>}
      <dl class="fp-kv" style={{ margin: "8px 0" }}>
        {!contactOnly && <><dt>Seen</dt><dd>{fmtTime(r.first)} → {fmtTime(r.last)} (UTC); {pl(r.days, "day")} with a session start; active at least {fmtDur(r.active_s)} (analysed windows)</dd></>}
        <dt>Baseline</dt><dd>{r.baseline ? <>{baselineText(r.baseline.class, r.ip)}; {pl(r.baseline.sessions, "session")} in the baseline
          {r.baseline.last_seen ? `, last seen ${fmtTime(r.baseline.last_seen)}` : ""} (at detection)</> : <>– <span class="fp-muted">({threatReasonText(age || "before_050")})</span></>}</dd>
        {!contactOnly && <><dt>Traffic</dt><dd>{pl(r.sessions, "session")}; {pl(r.flows, "analysed flow")}
          {r.after_window > 0 && `; +${fmtNum(r.after_window)} after the window (counted, not analysed${r.after_open ? ", at least" : ""})`}; sent {fmtBytes(r.sent)} / received {fmtBytes(r.rcvd)}
          {r.sent_ext > 0 && `; ${fmtBytes(r.sent_ext)} sent to external addresses`}</dd></>}
        {!contactOnly && <><dt title={BLOCKED_HELP}>Action mix</dt><dd>
          <span class="fp-stack" aria-hidden="true" style={{ verticalAlign: "-1px" }}>
            <i style={{ flexGrow: r.permitted, background: "var(--series-1)" }} /><i style={{ flexGrow: r.blocked, background: "var(--serious)" }} /></span>
          {fmtNum(r.permitted)} allowed, {fmtNum(r.blocked)} blocked ({r.blocked_share === null ? "–" : sharePct(r.blocked_share)} blocked share)
          {r.fully_blocked_edges > 0 && `; ${pl(r.fully_blocked_edges, "fully blocked edge")}`}
          {(ls || r.external) && pab && <div class="fp-small">New permitted services after a block: {pab.services.length
            ? `${pab.services.join(", ")} (${pl(pab.flows, "flow")}, ${pl(pab.sessions, "session")}, each in the same session)` : "none"}</div>}
        </dd></>}
        {r.external && !contactOnly && <><dt>Inbound</dt><dd>{pl(r.peers_int, "internal target")}; {pl(r.services, "service")}; {fmtNum(r.permitted)} permitted / {fmtNum(r.blocked)} blocked flows</dd></>}
        {!contactOnly && <><dt>Verdict</dt><dd>{r.anomalies > 0 ? <>
          {r.level ? <Level level={r.level} /> : "–"} {Number.isFinite(r.score) && <span>score {r.score}</span>}; {pl(r.anomalies, "anomaly", "anomalies")} of {pl(r.sessions, "session")}
          {" "}({fmtNum(r.outliers)} OUTLIER, {fmtNum(r.anomalies - r.outliers)} CLUSTER only)
          {d.clusters?.length > 0 && <div class="fp-small">{d.clusters.map((c) => `${c.id}: ${c.hosts.join(", ")}`).join("; ")}</div>}
          {Number.isFinite(r.first_flagged) && <div class="fp-small">First flagged {fmtTime(r.first_flagged)}{r.normal_for_s > 0 ? `: looked normal for ${fmtDur(r.normal_for_s)} since its first session in this window` : ""}</div>}
        </> : <NotFlagged>not flagged in this run</NotFlagged>}</dd></>}
        {r.anomalies > 0 && <><dt>Execution</dt><dd>{exec.length ? exec.map(([k, n]) => `${EXEC_SHORT[k] || k} ${fmtNum(n)}`).join(" · ") : "–"}<div class="fp-small fp-muted">{AI_UNKNOWN}</div></dd></>}
        <dt>Threat intel</dt><dd>{d.hits?.length ? d.hits.map((h, i) => <HitLine key={i} h={h} env={env} />)
          : r.intel?.rank === 0 ? `not listed (${r.intel.coverage === "whole_load" ? "whole load" : "analysed sessions"})`
          : <>– <span class="fp-muted">({threatReasonText(intelTile?.reason || "off")})</span></>}</dd>
        <dt>Patterns</dt><dd>{flaggedPatterns.length > 0 && <div>{flaggedPatterns.map((k) => {
            const m = patternMeta(k), id = attackOf(m.attack).id;
            return <div key={k}>{m.name} <span class="fp-muted fp-small">({ceilingText(m.qualifier)}{id ? `; ATT&CK ${id} (possible)` : ""})</span></div>;
          })}</div>}
          {nf?.length > 0 && <div class="fp-small"><NotFlagged>not flagged: {nf.map((k) => patternMeta(k).name).join(", ")}</NotFlagged> <span class="fp-muted">(no assessment)</span></div>}
          {/* a run made before 0.5.0: its unflagged sessions' patterns were not recorded */}
          {unrecordedNotFlagged(r) && <div class="fp-small"><NotFlagged>not flagged:</NotFlagged> – <span class="fp-muted">({threatReasonText(age || "before_050")})</span></div>}
          {!flaggedPatterns.length && !nf?.length && !unrecordedNotFlagged(r) && <span class="fp-muted">none</span>}</dd>
        {r.campaigns?.length > 0 && <><dt>Campaign</dt><dd>{r.campaigns.map((id) => (showCampaign
          ? <div key={id}><button type="button" class="fp-link" onClick={() => showCampaign(id)}>{campaignLineOf(run, id)}</button></div>
          : <div key={id}>{campaignLineOf(run, id)}</div>))}</dd></>}
        {!contactOnly && <><dt>Peers</dt><dd>{fmtNum(r.peers_int)} internal / {fmtNum(r.peers_ext)} external; fan-out: max burst {fmtNum(r.burst_max)}, at most
          {" "}{pl(r.dsts_on_one_service, "destination")} on one service, {pl(r.services_on_one_dst, "service")} on one destination
          {d.top_destinations?.length > 0 && <div class="fp-small">Top destinations: {d.top_destinations.map((x) => `${x.dst} (${fmtNum(x.flows)}${x.blocked ? `, ${fmtNum(x.blocked)} blocked` : ""})`).join(", ")}</div>}
          {d.top_services?.length > 0 && <div class="fp-small">Top services: {d.top_services.map((x) => `${x.service} (${fmtNum(x.flows)})`).join(", ")}</div>}</dd></>}
        {!contactOnly && <><dt>Dispositions</dt><dd>{disp.length ? disp.map(([k, n]) => `${DISPOSITION_LABEL[k] || k} ${fmtNum(n)}`).join(" · ") : <span class="fp-muted">none</span>}
          {r.tags?.asset_role && <div class="fp-small">Asset role: {r.tags.asset_role.role} ({r.tags.asset_role.cidr})</div>}
          {r.tags?.approved_source && <div class="fp-small">Approved source: {r.tags.approved_source.cidr} ({r.tags.approved_source.purpose}, owner {r.tags.approved_source.owner})</div>}</dd></>}
      </dl>
      {!contactOnly && <>
        <h3>Sessions</h3>
        <DataTable rows={d.sessions} rowKey={(s) => s.session_id} maxHeight={300} label={`Sessions of ${r.ip}`} onRowClick={(s) => openSession(s.session_id)} columns={[
          { key: "start", label: "Start (UTC)", render: (s) => <span><DateTime t={s.start} /><span class="fp-block fp-small fp-muted">{fmtDur(s.end - s.start)}</span></span> },
          // flows with what was blocked and what came after the window under them: one column less in a 420 px panel
          { key: "flows", label: "Flows", num: true, render: (s) => <span>{fmtNum(s.flows)}
            {s.blocked > 0 && <span class="fp-block fp-small fp-muted">{fmtNum(s.blocked)} blocked</span>}
            {s.after_window > 0 && <span class="fp-block fp-small fp-muted">+{fmtNum(s.after_window)} after</span>}</span> },
          { key: "level", label: "Level", sort: (s) => (s.flagged ? LEVEL_ORDER.length - LEVEL_ORDER.indexOf(s.level) : -1), render: (s) => (s.flagged
            ? <span>{s.level ? <Level level={s.level} /> : "–"}{Number.isFinite(s.score) && <span class="fp-small fp-muted"> {s.score}</span>}
              <span class="fp-block"><TypeBadges types={s.types} /></span></span> : <NotFlagged />) },
          { key: "patterns", label: "Patterns", sort: (s) => s.patterns.length, render: (s) => <span>{s.patterns.length
            ? (s.not_flagged ? <NotFlagged>{s.patterns.map((k) => patternMeta(k).name).join(", ")}</NotFlagged> : <span>{s.patterns.map((k) => patternMeta(k).name).join(", ")}</span>)
            : <span class="fp-muted">none</span>}
            {/* the session's listing (spec 2.2: the sessions' "listed") under its patterns */}
            {s.intel?.chip && <span class="fp-block">{s.intel.chip.listed ? <IntelBadge state="listed" label={s.intel.chip.label} refKey={s.intel.chip.key} />
              : <IntelBadge state="grey" notes={s.intel.chip.notes} />}</span>}</span> },
        ]} />
        <ActivityPanel d={d} />
      </>}
    </div>
  );
}

// ------------------------------------------------------------------ the second table
const REASON_BADGE = { listed: "listed", shared: "shared", common: "common", ignored: "ignored", range: "range", rare_external_peer: "rare external peer", beacon: "beacon", upload: "upload" };
const WINDOW_TEXT = { analysed: "analysed sessions", range: "whole load", both: "both" };
function AddressStrip({ address, scope, onClose, onSource, onChip }) {
  const { engine, env, run, toast, showDestinations } = useContext(Ctx);
  const [d, setD] = useState(null);
  useEffect(() => {
    let alive = true;
    engine.call("threatAddress", { address, scope })
      .then((x) => { if (alive && x.at === run?.at) setD(x); }, (e) => { if (alive) toast(e.message, "error"); });
    return () => { alive = false; };
  }, [address, run?.at, scope]);
  const hits = d?.hits || [];
  return (
    <div class="fp-card" style={{ marginTop: "10px", background: "var(--surface-2)" }} role="region" aria-label={`Hits of ${address}`}>
      <div class="fp-card-head">
        <h3 class="fp-mono" style={{ margin: 0 }}>{address}</h3>
        <div class="fp-row">
          <button class="fp-btn sm" type="button" onClick={() => onChip(address)}>Show its source IPs</button>
          <button class="fp-btn sm" type="button" onClick={onClose}>Close</button>
        </div>
      </div>
      {!d ? <div class="fp-muted" role="status">Loading…</div> : (
        <DataTable rows={hits} rowKey={(h) => `${h.peer}|${h.dir}|${h.window}`} sortable={false} maxHeight={260} label={`Hits of ${address}`} columns={[
          { key: "peer", label: "Peer", render: (h) => <span class="fp-mono">{h.peer}</span> },
          { key: "dir", label: "Direction", render: (h) => h.dir },
          { key: "outcome", label: "Outcome", render: (h) => outcomeText(h) },
          { key: "flows", label: "Flows", num: true, render: (h) => fmtNum(h.flows || 0) },
          { key: "first", label: "First–last (UTC)", render: (h) => <span><span class="fp-block"><DateTime t={h.first} /></span><span class="fp-block fp-muted">to <DateTime t={h.last} /></span></span> },
          { key: "act", label: "", render: (h) => (
            <span class="fp-row" style={{ gap: "4px" }}>
              {searchLink(env, h.spl, Number.isFinite(h.first) ? Math.floor(h.first) - 60 : undefined, Number.isFinite(h.last) ? Math.ceil(h.last) + 60 : undefined, "Events in Search", `Raw events between ${h.peer} and ${h.addr}`)}
              <button class="fp-btn sm" type="button" onClick={() => onSource(h.peer, address)}>Source IP in this tab</button>
              {showDestinations && (h.window === "analysed" || h.window === "both") && (
                <button class="fp-btn sm" type="button" onClick={() => showDestinations(h.dir === "in" ? `src:${address}` : `dst:${address}`)}>Pairs in Destinations</button>)}
            </span>) },
        ]} />
      )}
    </div>
  );
}

function AddressesCard({ scope, cardRef, onSource, onChip }) {
  const { engine, run, toast } = useContext(Ctx);
  const [q, setQ] = useState("");
  const [data, setData] = useState(null);
  const [sel, setSel] = useState(null);
  useEffect(() => {
    let alive = true;
    const t = setTimeout(() => {
      engine.call("threatAddresses", { q, scope, offset: 0, limit: PAGE })
        .then((d) => { if (alive && d.at === run?.at) setData({ ...d, q, asked: scope }); }, (e) => { if (alive) { setData(null); toast(e.message, "error"); } });
    }, q ? 150 : 0);
    return () => { alive = false; clearTimeout(t); };
  }, [run?.at, scope, q]);
  useEffect(() => { setSel(null); }, [run?.at, scope]);
  // the next page of the rows shown (their own scope and search text), added only while they are still the rows shown: a
  // scope or search changed meanwhile replaced them, and the page is dropped (as the source table's)
  const more = async () => {
    const at = data;
    try {
      const d = await engine.call("threatAddresses", { q: at.q, scope: at.asked, offset: at.rows.length, limit: PAGE });
      if (d.at === run?.at) setData((x) => (x === at ? { ...x, rows: [...x.rows, ...d.rows] } : x));
    } catch (e) { toast(e.message, "error"); }
  };
  const exportCsv = async () => {
    try {
      const r = await engine.call("threatExport", { what: "addresses", q, scope });
      download(`fortiprint-listed-rare-${stamp(run.at)}.csv`, r.text, r.mime);
    } catch (e) { toast(e.message, "error"); }
  };
  const rows = data?.rows || [], total = data?.total ?? 0;
  return (
    <div ref={cardRef} tabIndex={-1} style={{ marginTop: "14px", outline: "none" }}>
      <Card title={`Listed and rare addresses (${fmtNum(total)}${data?.more ? ` and ${fmtNum(data.more)} more` : ""})`} sub={ADDRESSES_SUB}
            actions={<button class="fp-btn sm" type="button" onClick={exportCsv}>Export CSV</button>}>
        <div class="fp-row" style={{ marginBottom: "10px" }}>
          <input class="fp-input" type="search" placeholder="Address, CIDR or reason" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 200px" }}
                 aria-label="Search listed and rare addresses" />
        </div>
        <DataTable rows={rows} rowKey={(r) => r.address} selectedKey={sel} maxHeight={480} label="Listed and rare addresses" sortable={false}
                   onRowClick={(r) => setSel(sel === r.address ? null : r.address)} columns={[
          { key: "address", label: "Address", render: (r) => <span class="fp-mono">{r.address}</span> },
          { key: "reasons", label: "Reasons", render: (r) => <span class="fp-disp">{r.reasons.map((k) => <span key={k} class="fp-tag" style={{ marginLeft: 0 }}>{REASON_BADGE[k] || k}</span>)}</span> },
          { key: "direction", label: "Direction", render: (r) => r.direction },
          { key: "sources", label: "Source IPs (flagged)", num: true, render: (r) => `${fmtNum(r.sources)} (${fmtNum(r.flagged_sources)})` },
          { key: "flows", label: "Flows", num: true, render: (r) => fmtNum(r.flows) },
          { key: "blocked", label: "Blocked", num: true, render: (r) => fmtNum(r.blocked) },
          { key: "sent", label: "Sent", num: true, render: (r) => fmtBytes(r.sent) },
          { key: "top_services", label: "Top services", render: (r) => <span class="fp-mono fp-small">{r.top_services.join(", ") || "none"}</span> },
          { key: "first", label: "First–last (UTC)", render: (r) => (Number.isFinite(r.first) ? <span><span class="fp-block"><DateTime t={r.first} /></span>
            <span class="fp-block fp-muted">to <DateTime t={r.last} /></span></span> : <Dash title="no time recorded" />) },
          { key: "window", label: "Window", render: (r) => WINDOW_TEXT[r.window] || r.window },
        ]} />
        <div class="fp-row" style={{ justifyContent: "space-between", marginTop: "8px" }}>
          <span class="fp-small fp-muted" role="status">{!data ? "Loading…" : `showing ${fmtNum(rows.length)} of ${fmtNum(total)}`}{data?.more ? ` (and ${fmtNum(data.more)} more not built: at most 2,000 rows)` : ""}</span>
          {data && rows.length < total && <button class="fp-btn sm" type="button" onClick={more}>Show {fmtNum(Math.min(PAGE, total - rows.length))} more</button>}
        </div>
        {sel && <AddressStrip key={`${sel}|${run.at}`} address={sel} scope={scope} onClose={() => setSel(null)} onSource={onSource} onChip={onChip} />}
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ the view
export function ThreatsView() {
  const { engine, run, status, toast, focus, setFocus, setTab } = useContext(Ctx);
  const [scopeSel, setScopeSel] = useState(null); // null: the worker's default (all when the run has external source IPs)
  const [show, setShow] = useState("flagged_or_intel");
  const [q, setQ] = useState("");
  const [chips, setChips] = useState([]);
  const [sort, setSort] = useState(null);
  const [summary, setSummary] = useState(null);
  const [page, setPage] = useState(null); // {base, q, rows, total}: the rows shown, of one filter
  const [selected, setSelected] = useState(null);
  const [panel, setPanel] = useState(null);
  const reveal = useRef(null); // a source opened from another view (or a hit's "Source IP in this tab"): its panel and its row
  const addrRef = useRef(null);
  const split = useSplitPanel(selected, () => setSelected(null));

  const scope = scopeSel ?? summary?.notes?.scope ?? null;
  const external = scope === "external";
  // sort: always a column the scope's table shows (the External columns are not in the other scopes, and the reverse): a
  // scope change (pickScope) or a new run (its default scope) drops a sort whose column goes, so the worker never sorts the
  // rows, or the export, by a column that is not shown
  const base = JSON.stringify([run?.at ?? null, scopeSel, show, chips, sort?.key ?? null, sort?.dir ?? null]);
  const args = { show, q, chips, sort: sort?.key ?? "default", dir: sort?.dir ?? "desc", scope: scopeSel };

  /**
   * A source IP asked for by another view (showSource) or by a hit's "Source IP in this tab": its panel, and its row as the
   * table's one row (the chip "source IP {ip}", Show All, no search text), so the row is in the table whatever page of the
   * whole list it is on, and Escape gives the focus back to it. The chip is removed with the keyboard as the others are.
   */
  const revealSource = (ip) => {
    reveal.current = ip;
    setChips([{ kind: "source", ip }]);
    setShow("all");
    setQ("");
    setSelected(ip);
  };
  // another view's request, read once: a source IP's panel (showSource), a chip (Patterns' "Show in Threat IPs": every
  // source IP with the pattern, flagged or not; WP4's campaign) or a Show option
  useEffect(() => {
    if (!focus?.source) return;
    revealSource(focus.source);
    setFocus((f) => ({ ...f, source: null }));
  }, [focus?.source]);
  useEffect(() => {
    const f = focus?.threatsFilter;
    if (!f) return;
    const chip = typeof f.pattern === "string" ? { kind: "pattern", key: f.pattern } : typeof f.campaign === "string" ? { kind: "campaign", id: f.campaign } : null;
    if (chip) { setChips((cs) => withChip(cs, chip)); setShow("all"); }
    else if (typeof f.show === "string" && THREAT_SHOW.some(([v]) => v === f.show)) {
      setChips((cs) => cs.filter((c) => c.kind !== "source"));
      setShow(f.show);
    }
    setFocus((x) => ({ ...x, threatsFilter: null }));
  }, [focus?.threatsFilter]);

  // a new run: the worker's default scope again (never External, so no sort by an External column), and no panel of the
  // old run's (but the source IP another view asked for)
  useEffect(() => {
    setScopeSel(null);
    setSort((x) => (x && !columnKeys(false).has(x.key) ? null : x));
    setSelected((x) => (x !== null && x === reveal.current ? x : null));
  }, [run?.at]);
  useEffect(() => {
    if (!run) { setSummary(null); return; }
    let alive = true;
    engine.call("threatSummary", { scope: scopeSel }).then((d) => {
      if (!alive || d.at !== run.at) return;
      setSummary(d);
      // a run without external source IPs has no External option
      if (!d.notes?.has_external) setShow((v) => (v === "external" ? "flagged_or_intel" : v));
    }, (e) => { if (alive) { setSummary(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [run?.at, scopeSel]);
  useEffect(() => {
    if (!run) { setPage(null); return; }
    let alive = true;
    // a short pause while typing in the search field; the worker keeps the sorted rows, so each call only filters them
    const t = setTimeout(() => {
      engine.call("threatSources", { ...args, offset: 0, limit: PAGE })
        .then((d) => { if (alive && d.at === run.at) setPage({ base, q, rows: d.rows, total: d.total }); },
              (e) => { if (alive) { setPage(null); toast(e.message, "error"); } });
    }, q ? 150 : 0);
    return () => { alive = false; clearTimeout(t); };
  }, [base, q]);
  useEffect(() => {
    if (!selected || !run) { setPanel(null); return; }
    let alive = true;
    engine.call("threatSource", { ip: selected }).then((d) => {
      if (!alive || d.at !== run.at) return;
      setPanel(d);
      if (reveal.current === selected) {
        reveal.current = null;
        // a source outside the scope chosen (an external one under Internal, an internal one under External): every
        // source IP again, so its row is shown
        if ((scopeSel === "internal" && d.row.external) || (scopeSel === "external" && !d.row.external)) setScopeSel(null);
      }
    }, (e) => { if (alive) { setPanel(null); setSelected(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [selected, run?.at]);

  if (!run) {
    return status?.baseline?.sessions ? <Empty title="No detection run yet">No detection run yet: load data and Analyse on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>
      : <Empty title="No baseline yet">Build a baseline first. Open <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  }
  const age = runAge(run);
  const coverage = intelCoverage(run.intel);
  const intelTile = summary?.tiles?.intel;
  const intelOn = intelTile?.reason !== "off";
  const shown = page && page.base === base ? page : null;
  const rows = shown?.rows || [], total = shown?.total ?? 0;
  const notes = summary?.notes;
  const more = async () => {
    const at = page;
    try {
      const d = await engine.call("threatSources", { ...args, q: at.q, offset: at.rows.length, limit: PAGE });
      if (d.at === run.at) setPage((x) => (x === at ? { ...x, rows: [...x.rows, ...d.rows] } : x));
    } catch (e) { toast(e.message, "error"); }
  };
  const exportCsv = async () => {
    try {
      const r = await engine.call("threatExport", { what: "sources", ...args });
      download(`fortiprint-threat-ips-${stamp(run.at)}.csv`, r.text, r.mime);
    } catch (e) { toast(e.message, "error"); }
  };
  const addChip = (chip) => { setChips((cs) => withChip(cs, chip)); setShow("all"); };
  const contactedChip = (address) => addChip({ kind: "contacted", address });
  // a hit's "Source IP in this tab": the peer's panel and row when it is a source IP of the run, else the "contacted" chip
  const openPeer = (peer, address) => engine.call("threatSource", { ip: peer })
    .then((d) => { if (d.at === run.at) revealSource(peer); }, () => contactedChip(address));
  const scrollToAddresses = () => { addrRef.current?.scrollIntoView?.({ block: "start" }); addrRef.current?.focus?.({ preventScroll: true }); };
  const nAll = summary && Number.isFinite(summary.tiles?.sources?.value) ? summary.tiles.sources.value + (summary.tiles.sources.contact_only || 0) : null;
  const emptyDefault = shown && !total && show === "flagged_or_intel" && !q.trim() && !chips.length;
  // External (the external source IPs) only in the scope All: under External it is every row, under Internal none
  const showOptions = THREAT_SHOW.filter(([v]) => v !== "external" || (notes?.has_external && scope === "all"));
  const pickScope = (v) => {
    setScopeSel(v);
    if (v !== "all" && show === "external") setShow("all");
    if (sort && !columnKeys(v === "external").has(sort.key)) setSort(null);
  };

  return (
    <div class="fp-grid">
      <Card title="Threat IPs" sub={threatsLimits(run, status.cfg)}>
        {notes?.filtered && <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>{filteredNote(notes.filtered)}</p>}
        {notes?.learned > 0 && <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>{learnedNote(notes.learned)}</p>}
        {/* the learned sessions with a listed contact (spec 3.3, 4.6: shown, never acted on) */}
        {run.intel?.learned_with_listed > 0 && <p class="fp-small fp-muted" data-intel-learned style={{ margin: "0 0 6px" }}>{learnedListedNote(run.intel.learned_with_listed)}</p>}
        {notes?.sources === "internal" && <p class="fp-small fp-note" role="note" style={{ margin: "0 0 6px" }}>{SOURCES_INTERNAL_NOTE}</p>}
        {notes?.sources_mixed && <p class="fp-small fp-warntext" style={{ margin: "0 0 6px" }}>{SOURCES_MIXED_NOTE}</p>}
        {notes?.has_external && notes.baseline_sources === "internal" && <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>{BASELINE_INTERNAL_NOTE}</p>}
        {age && <p class="fp-small fp-warntext" role="status" style={{ margin: "0 0 6px" }}>New vs baseline and patterns not flagged: – ({threatReasonText(age)}).</p>}
        {coverage && <p class="fp-small fp-muted" data-intel-coverage style={{ margin: "0 0 6px" }}>{coverage.text}</p>}
        {notes?.has_external && (
          <div class="fp-row" style={{ margin: "6px 0 0" }} role="group" aria-label="Source IPs counted">
            <span class="fp-small fp-muted">Source IPs:</span>
            <Seg value={scope} options={THREAT_SCOPES} onChange={pickScope} />
          </div>
        )}
      </Card>
      {!summary ? <div class="fp-muted" role="status">Loading…</div> : <>
        <Tiles summary={summary} show={show} setShow={setShow} onRare={scrollToAddresses} setTab={setTab} />
        {summary.series && (
          <div class="fp-grid cols-2">
            <ActivityCard title="Source IPs over time" kind="sources" summary={summary} />
            <ActivityCard title="Flows over time" kind="flows" summary={summary} />
          </div>
        )}
      </>}
      <div class={`fp-grid${selected ? " split fp-split-table" : ""}`} ref={split.ref} onKeyDown={split.onKeyDown}>
        <Card title={shown ? `Source IPs (${fmtNum(total)})` : "Source IPs"}
              actions={<button class="fp-btn sm" type="button" onClick={exportCsv}>Export CSV</button>}>
          <div class="fp-row" style={{ marginBottom: "10px" }}>
            <label class="fp-check">Show <select class="fp-input" value={show} onChange={(e) => setShow(e.target.value)} aria-label="Show">
              {showOptions.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select></label>
            <input class="fp-input" type="search" placeholder="Address, CIDR, pattern, ATT&CK id, signal, cluster or campaign" value={q}
                   onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 220px" }} aria-label="Search source IPs" />
            {chips.map((c) => (
              <span class="fp-chip" key={chipKey(c)}>{chipText(c)}
                <button type="button" aria-label={`Remove the filter ${chipText(c)}`} title="Remove" onClick={() => setChips((cs) => cs.filter((x) => chipKey(x) !== chipKey(c)))}>×</button>
              </span>))}
          </div>
          {emptyDefault ? (
            <div class="fp-empty" style={{ padding: "16px" }}>
              <p style={{ margin: "0 0 8px" }}>{THREATS_EMPTY}</p>
              {nAll > 0 && <button class="fp-btn sm" type="button" onClick={() => setShow("all")}>Show all {fmtNum(nAll)}</button>}
            </div>
          ) : (
            // the External scope's headers may wrap at spaces (fp-ext-cols): its eleven columns fit beside the panel at 1600 px
            <div class={external ? "fp-ext-cols" : undefined}>
              <DataTable rows={rows} rowKey={(r) => r.ip} columns={sourceColumns({ external, age, intelOn, intelReason: intelTile?.reason })} selectedKey={selected} maxHeight={640}
                         sort={sort} onSort={setSort} label="Source IPs" steadyWidth={`threats@${run.at}@${scope}`}
                         onRowClick={(r) => setSelected(r.ip)} />
            </div>
          )}
          <div class="fp-row" style={{ justifyContent: "space-between", marginTop: "8px" }}>
            <span class="fp-small fp-muted" role="status">{!shown ? "Loading…" : `showing ${fmtNum(rows.length)} of ${fmtNum(total)}`}</span>
            {shown && rows.length < total && <button class="fp-btn sm" type="button" onClick={more}>Show {fmtNum(Math.min(PAGE, total - rows.length))} more</button>}
          </div>
        </Card>
        {selected && (
          // stuck below the 42 px tab bar, as the Anomalies panel
          <Card style={{ position: "sticky", top: "52px", maxHeight: "calc(100vh - 112px)", overflow: "auto" }} panel>
            {!panel || panel.row.ip !== selected ? <div class="fp-muted" role="status">Loading…</div>
              : <ThreatPanel d={panel} age={age} intelTile={summary?.tiles?.intel} />}
          </Card>
        )}
      </div>
      <AddressesCard scope={scopeSel} cardRef={addrRef} onSource={openPeer} onChip={contactedChip} />
    </div>
  );
}
