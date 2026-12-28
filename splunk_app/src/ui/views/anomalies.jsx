import { useContext, useMemo, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Seg, TypeBadges, Verdict, Level, Score, SessionPanel, IntelBadge, EXEC_SHORT, QUALITY, analystActions, useSplitPanel } from "../components.jsx";
import { fmtScore, fmtTime, fmtNum, download } from "../format.js";
import { patternMeta, NOT_FLAGGED_TITLE, sigLabel } from "../triage.js";
import { LEGACY_RUN_BANNER, QUALITY_SHORT, DISPOSITION_SHORT, isLegacyRun, isLegacyAnalysis, assessmentOf, labelAfterLevel, rankKey, capitalise, futureText,
         runThresholdsText, thresholdsChanged } from "../triage.js";

const LEVELS = [["any", "any level"], ["likely", "likely"], ["suspected", "suspected"], ["possible", "possible"], ["no_indication", "no indication"], ["unknown", "unknown"]];
const SUB = "Only sessions flagged OUTLIER or CLUSTER are triaged. Sorted by attack assessment, then score. The triage is a first-pass, "
  + "firewall-only assessment computed in your browser from attack-type signals: OUTLIER and CLUSTER say a session is unusual, not "
  + "that it is an attack. Copy the LLM prompt from a session for an optional second opinion.";
const Dash = () => <span class="fp-muted">–</span>;
// what the filter text finds of a session's listing (spec 2.5: the word "listed", the listing's label, key and address)
const listedWords = (chip) => (chip ? ["listed", chip.label, chip.key, chip.address, ...(chip.notes || [])]
  .filter((t) => typeof t === "string" && t).map((t) => t.toLowerCase()) : []);
/**
 * A row's pattern keys (spec 2.5): a result's own (results[].patterns: every session's matches, flagged or not) and an
 * anomaly's triage patterns.
 */
const patternKeysOf = (r) => [...new Set([...(Array.isArray(r.patterns) ? r.patterns.filter((k) => typeof k === "string") : []),
  ...(r.analysis?.attack_assessment?.patterns || []).map((p) => p?.key).filter((k) => typeof k === "string")])];
// fmtTime's "2026-12-10 08:41:00Z" as two unbreakable parts, so a narrow column puts the time under the date
const DateTime = ({ text }) => {
  const i = text.indexOf(" ");
  return i < 0 ? text : <><span class="fp-nw">{text.slice(0, i)}</span> <span class="fp-nw">{text.slice(i + 1)}</span></>;
};

export function AnomaliesView() {
  const { engine, env, run, status, dispositions, refreshDispositions, runOp, refuseBusy, focus, setFocus, toast, showGraph, showSource, showCampaign, setTab } = useContext(Ctx);
  const [scope, setScope] = useState("anomalies");
  const [type, setType] = useState("all");
  const [q, setQ] = useState("");
  // the score field as typed, each keystroke (text: a number kept here was written back into the focused field at the next
  // render, so "2." became "2" and a 5 typed next made 52); read as a number for the filter, and shown so when the field is left
  const [minScoreText, setMinScoreText] = useState("0");
  const minScore = Number(minScoreText) || 0;
  const [level, setLevel] = useState("any");
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const [reload, setReload] = useState(0); // the session was added to or removed from the baseline
  // a pattern chip (from Patterns: "Show in Anomalies"): only sessions with the pattern, flagged or not
  const [pattern, setPattern] = useState(null);
  // a campaign chip (from Campaigns: "Open in Anomalies"; spec 2.5): only the campaign's member sessions of this run
  const [campaign, setCampaign] = useState(null);
  const selected = focus.session;
  // Escape in the table or the panel closes the panel and gives the focus back to the row
  const split = useSplitPanel(selected, () => setFocus((f) => ({ ...f, session: null })));

  // "Show in Anomalies" from Patterns: the pattern's chip, and every session (its unflagged ones show "not flagged"), once
  useEffect(() => {
    const chip = focus.anomaliesFilter;
    if (!chip) return;
    if (typeof chip.pattern === "string") { setPattern(chip.pattern); setScope("all"); }
    if (typeof chip.campaign === "string") { setCampaign(chip.campaign); setScope("anomalies"); }
    setFocus((f) => ({ ...f, anomaliesFilter: null }));
  }, [focus.anomaliesFilter]);
  // a session of the run that is not an anomaly, opened here (from the Patterns drill-down, the Overview, the graph): every
  // session is shown, so its row is in the table and Escape gives the focus back to it (spec 2.1)
  useEffect(() => {
    if (!run || !selected || scope !== "anomalies" || run.anomalies.some((a) => a.session_id === selected)) return;
    if (run.results.some((r) => r.session_id === selected)) setScope("all");
  }, [selected, run?.at]);

  // the stored labels and notes, those another browser tab saved included, are read when the table is shown and when a
  // session is opened: a label chosen in a tab that had not read them showed none, and its empty note box erased the stored
  // note (a failed read leaves the labels this page has)
  useEffect(() => { refreshDispositions().catch(() => {}); }, [selected]);
  useEffect(() => {
    if (!selected) { setDetail(null); return; }
    let alive = true;
    setLoading(true);
    engine.call("sessionDetail", { sessionId: selected })
      .then((d) => alive && setDetail(d), (e) => { if (alive) { setDetail(null); toast(e.message, "error"); } })
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [selected, run?.at, reload]);

  // each session's threat-intel listing (spec 2.5; results[].intel.chip, recorded at detection): the Source IP cell's chip
  const chipById = useMemo(() => new Map((run?.results || []).filter((r) => r.intel?.chip && typeof r.intel.chip === "object").map((r) => [r.session_id, r.intel.chip])), [run]);
  // the campaign chip's member sessions (run.campaigns; a run made before 0.5.0 has none: the chip shows no rows)
  const campaignMembers = useMemo(() => new Set(campaign ? (run?.campaigns?.campaigns || []).find((c) => c.id === campaign)?.sids || [] : []), [run, campaign]);
  const rows = useMemo(() => {
    if (!run) return [];
    const anomalyById = new Map(run.anomalies.map((a) => [a.session_id, a]));
    const base = scope === "anomalies" ? run.anomalies : run.results.map((r) => anomalyById.get(r.session_id) || r);
    const needle = q.trim().toLowerCase();
    return base.filter((r) => (type === "all" || r.types.includes(type))
      && (!pattern || patternKeysOf(r).includes(pattern))
      && (!campaign || campaignMembers.has(r.session_id))
      && ((r.analysis?.attack_assessment?.score ?? r.score ?? 0) >= minScore)
      && (level === "any" || assessmentOf(r)?.level === level)
      && (!needle || r.entity.toLowerCase().includes(needle) || r.session_id.toLowerCase().includes(needle)
          || (r.signals || []).some((sg) => (typeof sg === "string" ? sg : `${sg.kind} ${sg.text}`).toLowerCase().includes(needle))
          || patternKeysOf(r).some((k) => k.includes(needle) || patternMeta(k).name.includes(needle))
          || (typeof r.campaign?.id === "string" && r.campaign.id.toLowerCase().includes(needle))
          || listedWords(chipById.get(r.session_id)).some((t) => t.includes(needle))));
  }, [run, scope, type, q, minScore, level, pattern, campaign, campaignMembers, chipById]);

  if (!run) return <Empty title="No detection run yet">Analyse recent traffic on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;

  const exportRun = async (format) => {
    if (refuseBusy()) return; // another operation runs: the engine would refuse the export
    let r;
    try { r = await engine.call("exportRun", { format }); } catch (e) { toast(e.message, "error"); return; }
    download(`fortiprint-run-${new Date(run.at).toISOString().slice(0, 16).replace(/[:T]/g, "")}.${format}`, r.text, r.mime);
  };

  const legacy = isLegacyRun(run);
  const accepted = new Set(dispositions?.accepted || []);
  const actions = analystActions({ engine, runOp, refuseBusy, toast, refreshDispositions, onChanged: () => setReload((n) => n + 1) });
  const columns = [
    { key: "assessment", label: "Assessment", sort: rankKey, render: (r) => {
      if (isLegacyAnalysis(r.analysis)) return <Verdict verdict={r.analysis.verdict} muted />;
      const aa = assessmentOf(r);
      // an unflagged session with a pattern: listed, never assessed (no level)
      if (!aa && !r.types?.length && r.patterns?.length) return <span class="fp-notflagged" title={NOT_FLAGGED_TITLE}>not flagged</span>;
      if (!aa) return <Dash />;
      // the badge, then the patterns (two lines at most; the whole label on hover and in the session panel)
      const rest = labelAfterLevel(aa);
      return <span class="fp-assess" title={aa.label ? capitalise(aa.label) : undefined}><Level level={aa.level} />{rest && <span class="fp-assess-rest">{rest}</span>}</span>;
    } },
    { key: "score", label: "Score", num: true, sort: rankKey, render: (r) => {
      const aa = isLegacyAnalysis(r.analysis) ? null : assessmentOf(r);
      return aa ? <Score score={aa.score} /> : <Dash />;
    } },
    { key: "execution", label: "Execution", nowrap: true, sort: (r) => r.analysis?.execution?.class ?? r.exec_class ?? null,
      render: (r) => EXEC_SHORT[r.analysis?.execution?.class ?? r.exec_class] || <Dash /> },
    { key: "evidence", label: "Evidence", nowrap: true, sort: (r) => r.analysis?.evidence_quality?.rating ?? r.quality ?? null, render: (r) => {
      const q = r.analysis?.evidence_quality?.rating ?? r.quality;
      return QUALITY_SHORT[q] ? <span title={QUALITY[q]}>{QUALITY_SHORT[q]}</span> : <Dash />;
    } },
    { key: "types", label: "Type", sort: (r) => r.types.join(","), render: (r) => <TypeBadges types={r.types} /> },
    { key: "entity", label: "Source IP", render: (r) => {
      const ap = r.annotations?.approved_source, chip = chipById.get(r.session_id);
      // the listing under the address (spec 2.5: no new column, and the column no wider)
      return <span class="fp-mono">{r.entity}{ap && !ap.expired && <span class="fp-tag" title={`Approved source: ${ap.purpose}, owner ${ap.owner}. Still scored.`}>approved (still scored)</span>}
        {chip && <span class="fp-block">{chip.listed ? <IntelBadge state="listed" label={chip.label} refKey={chip.key} />
          : <IntelBadge state="grey" label={chip.label} refKey={chip.key} notes={chip.notes} />}</span>}</span>;
    } },
    // the date and the time each kept whole, one over the other: the column is 60 px narrower than on one line
    { key: "start", label: "Start (UTC)", render: (r) => <DateTime text={fmtTime(r.start)} /> },
    { key: "nn_score", label: "NN sim.", num: true, render: (r) => fmtScore(r.nn_score) },
    { key: "signals", label: "Top signal", nowrap: true, sort: (r) => (r.signals || []).length, render: (r) => {
      const sg = (r.signals || []).map((x) => (typeof x === "string" ? { kind: x } : x)).filter((x) => x.kind !== "new_host")
        .sort((a, b) => (b.severity || 0) - (a.severity || 0));
      return sg.length ? <span title={sg.map((x) => x.text || sigLabel(x.kind)).join("\n")}>{sigLabel(sg[0].kind)}{sg.length > 1 ? <span class="fp-muted"> +{sg.length - 1}</span> : ""}</span> : <span class="fp-muted">–</span>;
    } },
    // the label and the "accepted" tag each kept whole, the tag under the label where the column is narrower than both: the
    // column stays as wide as its header whatever the analyst sets (on one line, "TP accepted" widened the table and moved
    // the session panel)
    { key: "disposition", label: "Disposition", sort: (r) => (legacy ? null : dispositions?.entries?.[r.session_id]?.label ?? null), render: (r) => {
      if (legacy) return <Dash />;
      const d = DISPOSITION_SHORT[dispositions?.entries?.[r.session_id]?.label];
      const acc = accepted.has(r.session_id);
      return d || acc ? <span class="fp-disp">{d && <span class="fp-nw">{d}</span>}{acc && <span class="fp-tag">accepted</span>}</span> : <Dash />;
    } },
  ];

  return (
    <div class="fp-grid split fp-split-table" ref={split.ref} onKeyDown={split.onKeyDown}>
      <Card title={scope === "anomalies" ? `Anomalies (${fmtNum(rows.length)})` : `Sessions (${fmtNum(rows.length)})`}
            sub={SUB}
            actions={<>
              <button class="fp-btn sm" type="button" onClick={() => exportRun("csv")}>Export CSV</button>
              <button class="fp-btn sm" type="button" onClick={() => exportRun("json")}>Export JSON</button>
            </>}>
        {status.future && <p class="fp-warntext fp-small" role="status" style={{ margin: "0 0 10px" }}>{status.future.text}</p>}
        {legacy && <p class="fp-warntext fp-small" role="status" style={{ margin: "0 0 10px" }}>{LEGACY_RUN_BANNER}</p>}
        <div class="fp-row" style={{ marginBottom: "10px" }}>
          <Seg value={scope} options={[["anomalies", "Anomalies"], ["all", "All sessions"]]} onChange={setScope} />
          {pattern && <span class="fp-chip">pattern {patternMeta(pattern).name}
            <button type="button" aria-label={`Remove the filter pattern ${patternMeta(pattern).name}`} title="Remove" onClick={() => setPattern(null)}>×</button></span>}
          {campaign && <span class="fp-chip">campaign {campaign}
            <button type="button" aria-label={`Remove the filter campaign ${campaign}`} title="Remove" onClick={() => setCampaign(null)}>×</button></span>}
          <Seg value={type} options={[["all", "Any type"], ["OUTLIER", "OUTLIER"], ["CLUSTER", "CLUSTER"]]} onChange={setType} />
          <input class="fp-input" type="search" placeholder="Filter source IP, session, signal, pattern, campaign or listed" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 160px" }} aria-label="Filter" />
          <select class="fp-input" value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Level">
            {LEVELS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <label class="fp-check">score ≥ <input class="fp-input" type="number" min="0" max="10" value={minScoreText} style={{ width: "56px" }}
                                                          onInput={(e) => setMinScoreText(e.target.value)} onBlur={() => setMinScoreText(String(minScore))} /></label>
        </div>
        {/* as wide as the widest the run's rows have made it (steadyWidth): a filter that hides rows does not narrow the
            table, and so does not move the session panel or the filter box being typed in */}
        <DataTable rows={rows} columns={columns} selectedKey={selected} maxHeight={640} steadyWidth={`anomalies@${run.at}`}
                   onRowClick={(r) => setFocus((f) => ({ ...f, session: r.session_id }))} />
        <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
          Thresholds for this run: {runThresholdsText(run)}
          {thresholdsChanged(run, status.cfg) && " - the configured thresholds have changed since; re-score the run on Data & baseline."}
        </p>
      </Card>
      {/* stuck below the 42 px tab bar; 112 = 52 + .fp-main's 60 px bottom padding, which the grid cannot pass */}
      <Card style={{ position: "sticky", top: "52px", maxHeight: "calc(100vh - 112px)", overflow: "auto" }} panel>
        {loading && !detail ? <div class="fp-muted">Loading…</div> : (
          <SessionPanel detail={detail} env={env} toast={toast} engine={engine} onShowGraph={showGraph} onShowSource={showSource} onShowCampaign={showCampaign} cfg={status.cfg} legacy={legacy}
                        dispositions={dispositions} actions={actions} future={futureText(status)}
                        onOpen={(sid) => setFocus((f) => ({ ...f, session: sid }))} />
        )}
      </Card>
    </div>
  );
}
