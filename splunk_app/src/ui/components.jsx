import { Fragment } from "preact";
import { useState, useMemo, useEffect } from "preact/hooks";
import { fmtNum, fmtScore, fmtTime, fmtWhen, fmtBytes, fmtDur, copyText } from "./format.js";
import {
  LEVEL, EXEC_SHORT, QUALITY, BLOCKED_HELP, SCORE_HELP, ALLOWED_HELP, isLegacyAnalysis, capitalise, notableText, sessionMeasures, timingCells,
  DISPOSITION_OPTIONS, DISPOSITION_LABEL, NOTE_PLACEHOLDER, ACCEPT_HELP, UNDO_ACCEPT_TOAST, NO_SIGNALS, objectsOf, textsOf, analysisOf,
} from "./triage.js";

export { LEVEL, EXEC_SHORT, QUALITY, BLOCKED_HELP };

export const Card = ({ title, sub, actions, children, style }) => (
  <section class="fp-card" style={style}>
    {(title || actions) && <div class="fp-card-head"><h2>{title}</h2>{actions && <div class="fp-row">{actions}</div>}</div>}
    {sub && <p class="sub">{sub}</p>}
    {children}
  </section>
);

export const Tile = ({ label, value, note }) => (
  <div class="fp-tile"><div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}</div>
);

export const TypeBadge = ({ type }) => <span class={`fp-badge type-${type}`}><span class="dot" />{type}</span>;
export const TypeBadges = ({ types }) => {
  const ts = textsOf(types);
  return ts.length ? <span class="fp-row" style={{ gap: "4px", display: "inline-flex" }}>{ts.map((t) => <TypeBadge type={t} key={t} />)}</span> : <span class="fp-muted">normal</span>;
};

// The 0.3.0 triage (verdict and risk score): only for runs made by an older version (§6.11).
const VERDICT = {
  likely_malicious: { label: "Likely malicious", color: "var(--critical)", icon: "M8 1l7 13H1z M8 6v4 M8 11.5v.5" },
  suspicious: { label: "Suspicious", color: "var(--serious)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M8 4.5v4.5 M8 11v.5" },
  benign: { label: "Benign", color: "var(--good)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M4.8 8.2l2.2 2.2 4.2-4.6" },
};
/** Status = icon + label + colour, never colour alone. */
function StatusIcon({ v, muted }) {
  return (
    <span class="fp-verdict" style={{ color: muted ? "var(--text-secondary)" : "var(--text-primary)", fontWeight: muted ? 400 : undefined }}>
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke={v.color} stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={v.icon} /></svg>
      {v.label}
    </span>
  );
}

/** The old verdict of a run made by an older version. */
export function Verdict({ verdict, muted = false }) {
  return <StatusIcon v={VERDICT[verdict] || { label: verdict || "–", color: "var(--text-secondary)", icon: "" }} muted={muted} />;
}

/** The old 0–10 risk score of a run made by an older version. */
export function Risk({ score }) {
  const c = score >= 7 ? "var(--critical)" : score >= 3 ? "var(--serious)" : "var(--good)";
  return <span class="fp-risk"><b style={{ minWidth: "18px", textAlign: "right" }}>{score ?? "–"}</b><span class="bar"><i style={{ width: `${(score || 0) * 10}%`, background: c }} /></span></span>;
}

/** Attack-assessment level: likely (firewall-only), suspected, possible, no indication or unknown. */
export function Level({ level }) {
  return <StatusIcon v={LEVEL[level] || { label: level || "–", color: "var(--text-secondary)", icon: "" }} />;
}

/** The attack assessment's 0–10 score (attack-type signals only). */
export function Score({ score }) {
  const ok = Number.isFinite(score);
  const c = score >= 7 ? "var(--critical)" : score >= 4 ? "var(--serious)" : score >= 1 ? "var(--warning)" : "var(--text-secondary)";
  return (
    <span class="fp-risk" title={SCORE_HELP}>
      <b style={{ minWidth: "18px", textAlign: "right" }}>{ok ? score : "–"}</b>
      <span class="bar"><i style={{ width: `${ok ? Math.max(0, Math.min(10, score)) * 10 : 0}%`, background: c }} /></span>
    </span>
  );
}

/** A label with a "?" marker whose title explains it (the blocked definition, D3). */
export const Help = ({ children, title }) => <span title={title}>{children} <span class="fp-help" aria-hidden="true">?</span></span>;

/** Sortable table. columns: [{key, label, num, render(row), sort(row)}] */
export function DataTable({ columns, rows, onRowClick, selectedKey, rowKey = (r) => r.session_id, maxHeight = 520, initialSort }) {
  const [sort, setSort] = useState(initialSort || null);
  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    const val = col?.sort || ((r) => r[sort.key]);
    return [...rows].sort((a, b) => {
      const x = val(a), y = val(b);
      const r = x === y ? 0 : x === null || x === undefined ? 1 : y === null || y === undefined ? -1 : x < y ? -1 : 1;
      return sort.dir === "asc" ? r : -r;
    });
  }, [rows, sort, columns]);
  return (
    <div class="fp-table-wrap" style={{ maxHeight: `${maxHeight}px` }}>
      <table class="fp-table">
        <thead><tr>{columns.map((c) => (
          <th key={c.key} class={c.num ? "num" : ""} style={{ cursor: "pointer" }} aria-sort={sort?.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
              onClick={() => setSort((s) => ({ key: c.key, dir: s?.key === c.key && s.dir === "desc" ? "asc" : "desc" }))}>
            {c.title ? <Help title={c.title}>{c.label}</Help> : c.label}{sort?.key === c.key ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
          </th>))}</tr></thead>
        <tbody>
          {sorted.map((r) => (
            <tr key={rowKey(r)} class={onRowClick ? "clickable" : ""} aria-selected={selectedKey && rowKey(r) === selectedKey ? "true" : "false"}
                onClick={onRowClick ? () => onRowClick(r) : undefined} tabIndex={onRowClick ? 0 : undefined}
                onKeyDown={onRowClick ? (e) => { if (e.key === "Enter") onRowClick(r); } : undefined}>
              {columns.map((c) => <td key={c.key} class={c.num ? "num" : ""}>{c.render ? c.render(r) : r[c.key]}</td>)}
            </tr>
          ))}
          {!sorted.length && <tr><td colSpan={columns.length} class="fp-muted" style={{ textAlign: "center", padding: "16px" }}>No rows</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

export const Empty = ({ title, children }) => <div class="fp-empty"><h2>{title}</h2><div>{children}</div></div>;

/** Segmented buttons; options are [value, label] or [value, label, {disabled, title}]. */
export function Seg({ value, options, onChange }) {
  return <span class="fp-seg" role="group">{options.map(([v, label, o]) => (
    <button type="button" key={v} aria-pressed={value === v ? "true" : "false"} disabled={!!o?.disabled} title={o?.title}
            onClick={() => onChange(v)}>{label}</button>))}</span>;
}

export function CopyButton({ text, label = "Copy", toast }) {
  return <button class="fp-btn sm" type="button" onClick={async () => { const ok = await copyText(typeof text === "function" ? await text() : text); toast?.(ok ? "Copied to clipboard" : "Copy failed - select and copy manually", ok ? "info" : "warn"); }}>{label}</button>;
}

function Neighbours({ title, hits, onOpen }) {
  if (!hits?.length) return <div class="fp-small fp-muted">{title}: none</div>;
  return (
    <div>
      <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>{title}</div>
      {hits.map((h) => (
        <div class="fp-nb" key={h.meta.session_id}>
          <span class="fp-scorebar" style={{ width: `${Math.max(2, h.score * 60)}px` }} />
          <span class="score">{fmtScore(h.score)}</span>{" "}
          <button class="fp-link fp-mono" type="button" onClick={() => onOpen?.(h.meta.session_id)}>{h.meta.session_id}</button>
          {h.text && <div class="txt">{h.text}</div>}
        </div>
      ))}
    </div>
  );
}

// a list of texts (an imported bundle's documents can hold anything): its strings only
const Bullets = ({ items }) => {
  const xs = textsOf(items);
  return xs.length ? <ul class="fp-bullets">{xs.map((x, i) => <li key={i}>{x}</li>)}</ul> : null;
};
const plural = (n, one) => `${fmtNum(n)} ${n === 1 ? one : `${one}s`}`;

/** "{id}: {k} source IPs, similarity {min}–{max}, starts within {spread}, {shared} shared targets (mean Jaccard {j})" */
function clusterLine(c, ev) {
  const head = `${c.id}: ${plural(c.hosts?.length ?? 0, "source IP")}, similarity ${c.min_similarity}–${c.max_similarity}`;
  if (!ev) return head;
  return `${head}, starts within ${fmtDur(ev.start_spread_s)}, ${plural(ev.shared, "shared target")}`
    + (ev.jaccard_mean === null || ev.jaccard_mean === undefined ? "" : ` (mean Jaccard ${ev.jaccard_mean})`);
}

/** The approved-source annotation (never changes the score). */
function approvedLine(ap) {
  return ap.expired ? `expired ${ap.expires}: treated as not approved`
    : `${ap.purpose} · owner ${ap.owner} · expires ${ap.expires || "never"} · still scored`;
}

/** The five-part triage (format 2): attack assessment, execution, evidence quality, impact and AI involvement. */
function Triage({ a }) {
  const aa = a.attack_assessment || {}, ex = a.execution || {}, q = a.evidence_quality || {};
  const none = aa.level === "no_indication" || aa.level === "unknown";
  const notable = none ? notableText(a.summary) : "";
  return (
    <>
      <h3>Triage ({a.backend === "heuristic" ? "heuristic" : "LLM"})</h3>
      <dl class="fp-kv fp-triage">
        <dt>Attack assessment</dt>
        <dd>
          <div class="fp-row"><Level level={aa.level} /><span>{capitalise(aa.label)}</span><Score score={aa.score} /></div>
          {none ? (notable && <p class="fp-small" style={{ margin: "4px 0 0" }}>{notable}</p>)
            : objectsOf(aa.patterns).map((p, i) => (
              <div class="fp-pattern" key={`${p.key}|${i}`}>
                <b>{p.name}</b>
                <Bullets items={p.evidence} />
                {p.validate && <div class="fp-small fp-muted">Validate: {p.validate}</div>}
              </div>
            ))}
        </dd>
        <dt>Execution</dt>
        <dd>{ex.label}<Bullets items={ex.reasons} />{ex.adaptive_note && <p class="fp-note">{ex.adaptive_note}</p>}</dd>
        <dt>Evidence quality</dt>
        <dd>{QUALITY[q.rating] || q.rating || "–"}<Bullets items={q.reasons} />{q.not_checked && <div class="fp-small fp-muted">{q.not_checked}</div>}</dd>
        <dt>Impact</dt><dd>{a.impact}</dd>
        <dt>AI involvement</dt><dd>{a.ai_involvement}</dd>
      </dl>
      {textsOf(a.context).length > 0 && <><h3>Context</h3><Bullets items={textsOf(a.context)} /></>}
      {textsOf(a.attack_techniques).length > 0 && <div class="fp-small"><span class="fp-muted">ATT&CK (possible):</span> {textsOf(a.attack_techniques).join("; ")}</div>}
      {textsOf(a.recommended_actions).length > 0 && <details class="fp-details"><summary>Recommended actions</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{textsOf(a.recommended_actions).map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
    </>
  );
}

/** The 0.3.0 triage block, for runs made by an older version: no dispositions, no LLM prompt. */
function LegacyTriage({ a }) {
  return (
    <>
      <h3>Triage (older version)</h3>
      <div class="fp-row"><Verdict verdict={a.verdict} /><Risk score={a.risk_score} /></div>
      {a.summary && <p style={{ margin: "6px 0" }}>{a.summary}</p>}
      {objectsOf(a.risk_factors).length > 0 && <ul style={{ margin: "4px 0 6px 18px", padding: 0 }}>{objectsOf(a.risk_factors).map((f, i) => <li key={i}><b>+{f.score_modifier}</b> {f.explanation}</li>)}</ul>}
      {textsOf(a.attack_techniques).length > 0 && <div class="fp-small"><span class="fp-muted">ATT&CK:</span> {textsOf(a.attack_techniques).join("; ")}</div>}
      {textsOf(a.recommended_actions).length > 0 && <details class="fp-details"><summary>Recommended actions</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{textsOf(a.recommended_actions).map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
    </>
  );
}

/**
 * What the Anomalies view's session panel does with an analyst's disposition and accept as normal (§6.7): set(sid, label,
 * note) - label null clears it -, accept(sid) and undo(sid). onChanged runs after the baseline changed (the panel reloads).
 */
export function analystActions({ engine, runOp, toast, refreshDispositions, onChanged }) {
  return {
    async set(sid, label, note) {
      try {
        await engine.call("setDisposition", { sessionId: sid, label, note });
        await refreshDispositions();
      } catch (e) { toast(e.message, "error"); }
    },
    async accept(sid) {
      if (!confirm(`${ACCEPT_HELP}\n\nAdd ${sid} to the baseline as normal behaviour?`)) return;
      const r = await runOp("acceptAsNormal", { sessionId: sid }).catch(() => null);
      if (r) { toast(`Added ${sid} to the baseline as normal behaviour.`); onChanged?.(); }
    },
    async undo(sid) {
      const r = await runOp("undoAccept", { sessionId: sid }).catch(() => null);
      if (r) { toast(UNDO_ACCEPT_TOAST, "warn"); onChanged?.(); }
    },
  };
}

/** "Accepted as normal on …" and its Undo (§6.7): also after a re-score, when the session is no longer an anomaly. */
function AcceptedLine({ sid, accepted, actions, future }) {
  return <>
    <span class="fp-small">Accepted as normal on {fmtWhen(accepted.at)}.</span>
    <button class="fp-btn sm" type="button" disabled={!!future} title={future || undefined} onClick={() => actions.undo(sid)}>Undo</button>
  </>;
}

/**
 * The disposition of an anomaly (stored in this browser), its note, and accept as normal or its undo. future: the text for
 * data a newer version wrote (futureText), which the engine refuses these writes for: the controls are disabled with it.
 */
function Disposition({ sid, entry, accepted, actions, future }) {
  const saved = entry?.note || "";
  const [note, setNote] = useState(saved);
  useEffect(() => { setNote(saved); }, [sid, saved]);
  const label = entry?.label || null;
  const options = DISPOSITION_OPTIONS.map(([v, l, o]) => [v, l, future ? { disabled: true, title: future }
    : v === "clear" ? { disabled: !label, title: "Remove the disposition and its note" } : o]);
  return (
    <>
      <h3>Disposition</h3>
      <div class="fp-row">
        <Seg value={label} options={options} onChange={(v) => actions.set(sid, v === "clear" ? null : v, v === "clear" ? undefined : note)} />
        {label && <span class="fp-small fp-muted">{DISPOSITION_LABEL[label]}{entry?.at ? ` · ${fmtWhen(entry.at)}` : ""}</span>}
      </div>
      <textarea class="fp-input fp-note-input" rows="2" maxLength={500} value={note} placeholder={NOTE_PLACEHOLDER}
                aria-label="Disposition note" onInput={(e) => setNote(e.target.value)} />
      <div class="fp-row" style={{ marginTop: "6px" }}>
        <button class="fp-btn sm" type="button" disabled={!!future || !label || note === saved}
                title={future || (label ? undefined : "Choose a disposition first")} onClick={() => actions.set(sid, label, note)}>Save note</button>
        <span style={{ flex: 1 }} />
        {accepted ? <AcceptedLine sid={sid} accepted={accepted} actions={actions} future={future} />
          : <button class="fp-btn sm" type="button" disabled={!!future} title={future || ACCEPT_HELP} onClick={() => actions.accept(sid)}>Accept as normal</button>}
      </div>
    </>
  );
}

/** A signal's text, and its full details list when the text shows fewer of them. */
function Signal({ s }) {
  const details = Array.isArray(s.details) ? s.details.map(String) : [];
  const text = s.text || s.kind;
  const more = details.some((d) => !String(text).includes(d));
  return (
    <div class="fp-sig"><span class="sev">{s.pillar || "signal"} · sev {s.severity ?? "?"}</span>
      <span>{text}{more && <details class="fp-details"><summary>Details ({fmtNum(details.length)})</summary><Bullets items={details} /></details>}</span>
    </div>
  );
}

/** "By direction" / "By protocol" (D9, D12). */
function SplitTable({ head, rows }) {
  if (!rows.length) return "–";
  return (
    <table class="fp-table fp-mini">
      <thead><tr><th>{head}</th><th class="num">Flows</th><th class="num">Destinations</th><th class="num"><Help title={BLOCKED_HELP}>Blocked</Help></th><th class="num">Sent / received</th></tr></thead>
      <tbody>{rows.map((r) => <tr key={r.key}><td>{r.label}</td><td class="num">{fmtNum(r.flows)}</td><td class="num">{fmtNum(r.peers)}</td><td class="num">{fmtNum(r.blocked)}</td><td class="num">{r.ratio}</td></tr>)}</tbody>
    </table>
  );
}

/** Session measures (P1.4) from the document's features; measures the document lacks are skipped. */
function Measures({ features, minIntervals }) {
  const rows = sessionMeasures(features, minIntervals);
  if (!rows.length) return null;
  return (
    <>
      <h3>Session measures</h3>
      <dl class="fp-kv">
        {rows.map((m) => (
          <Fragment key={m.label}>
            <dt>{m.help ? <Help title={m.title}>{m.label}</Help> : m.label}</dt>
            <dd>
              {m.table ? <SplitTable head={m.head} rows={m.table} /> : m.lines ? m.lines.map((l, i) => <div key={i}>{l}</div>) : m.text}
              {m.note && <div class="fp-small fp-muted">{m.note}</div>}
            </dd>
          </Fragment>
        ))}
      </dl>
    </>
  );
}

/** Everything about one session: triage, signals, measures, fingerprint, vector-DB neighbours, connections. */
export function SessionPanel({ detail, onOpen, env, toast, engine, onShowGraph, cfg, legacy = false, dispositions = null, actions = null, future = null }) {
  if (!detail) return <Empty title="Select a session">Pick a row to see its fingerprint, key signals and nearest baseline sessions.</Empty>;
  const { doc, anomaly, neighbours, spl, collection, clusterEvidence } = detail;
  const raw = anomaly?.analysis || doc?.analysis;
  const a = analysisOf(raw);
  const old = legacy || isLegacyAnalysis(a);
  const sid = doc?.session_id;
  const ann = anomaly?.annotations;
  const minIv = cfg?.min_timing_intervals ?? 5;
  // the document's lists keep only their objects: an imported bundle's documents can hold anything
  const signals = objectsOf(doc.signals), rows = objectsOf(doc.edges);
  const edges = rows.filter((e) => !e.note), edgeNote = rows.find((e) => e.note)?.note;
  const cell = (v, f = (x) => x) => (v === null || v === undefined ? "–" : f(v));
  return (
    <div>
      <div class="fp-card-head">
        <h2 class="fp-mono" style={{ fontSize: "13.5px" }}>{sid}</h2>
        <div class="fp-row">
          {env?.inSplunk && <a class="fp-btn sm" href={env.searchUrl(spl, Math.floor(doc.start) - 60, Math.ceil(doc.end || doc.start) + 60)} target="_blank" rel="noopener">Events in Search</a>}
          {anomaly && !old && <CopyButton label="Copy LLM prompt (optional second opinion)" toast={toast} text={async () => (await engine.call("prompt", { sessionId: sid })).prompt} />}
          {onShowGraph && collection === "live" && <button class="fp-btn sm" type="button" onClick={() => onShowGraph(doc.entity)}>Show host in graph</button>}
        </div>
      </div>
      <dl class="fp-kv" style={{ margin: "8px 0" }}>
        <dt>Source IP</dt><dd>{doc.entity}</dd>
        {ann?.asset_role && <><dt>Asset role</dt><dd>{ann.asset_role.role} ({ann.asset_role.cidr})</dd></>}
        {ann?.approved_source && <><dt>Approved source</dt><dd>{approvedLine(ann.approved_source)}</dd></>}
        <dt>Window</dt><dd>{fmtTime(doc.start)} → {fmtTime(doc.end)}</dd>
        <dt>Collection</dt><dd>{collection === "live" ? "last detection run" : "baseline"}</dd>
        {doc.types !== undefined && <><dt>Result</dt><dd><TypeBadges types={doc.types} /></dd></>}
        {doc.nn_score !== undefined && <><dt>NN similarity</dt><dd>{fmtScore(doc.nn_score)} (own history {fmtScore(doc.own_history_score)})</dd></>}
        {anomaly?.cluster && <><dt>Cluster</dt><dd>{clusterLine(anomaly.cluster, clusterEvidence)}</dd></>}
      </dl>
      {a && (isLegacyAnalysis(a) ? <LegacyTriage a={a} /> : <Triage a={a} />)}
      {actions && (anomaly && !old
        ? <Disposition sid={sid} entry={dispositions?.entries?.[sid] || null} accepted={detail.accepted || null} actions={actions} future={future} />
        // accepted, and no longer an anomaly once re-scored (or not one of this run): Undo stays reachable
        : detail.accepted && <div class="fp-row" style={{ margin: "8px 0" }}><AcceptedLine sid={sid} accepted={detail.accepted} actions={actions} future={future} /></div>)}
      <h3>Key signals</h3>
      {signals.length ? signals.map((s, i) => <Signal s={s} key={i} />)
        : <div class="fp-muted fp-small">{NO_SIGNALS}</div>}
      <Measures features={doc.features} minIntervals={minIv} />
      <h3>Fingerprint (what was embedded)</h3>
      <pre class="fp-pre">{doc.text}</pre>
      <h3>Nearest baseline sessions (vector DB)</h3>
      {neighbours ? <>
        <Neighbours title="Any host" hits={neighbours.any} onOpen={onOpen} />
        <Neighbours title="Same host (own history)" hits={neighbours.same_host} onOpen={onOpen} />
        <Neighbours title="Other hosts" hits={neighbours.other_hosts} onOpen={onOpen} />
      </> : <div class="fp-muted">–</div>}
      {edges.length > 0 && <>
        <h3>Connections (top {edges.length})</h3>
        <DataTable rowKey={(r) => `${r.dst}|${r.service}`} maxHeight={300} rows={edges} columns={[
          { key: "dst", label: "Peer", render: (r) => <span class="fp-mono">{r.dst}</span> },
          { key: "service", label: "Service" },
          { key: "internal", label: "Scope", render: (r) => (r.internal ? "internal" : "external") },
          { key: "flows", label: "Flows", num: true },
          { key: "allowed", label: "Allowed", num: true, title: ALLOWED_HELP, render: (r) => cell(r.allowed) },
          { key: "blocked", label: "Blocked", num: true, title: BLOCKED_HELP },
          { key: "sent", label: "Sent", num: true, render: (r) => fmtBytes(r.sent) },
          { key: "rcvd", label: "Rcvd", num: true, render: (r) => fmtBytes(r.rcvd) },
          { key: "offset_s", label: "+s first", num: true, render: (r) => cell(r.offset_s, (v) => fmtNum(v, 1)) },
          { key: "last_s", label: "+s last", num: true, render: (r) => cell(r.last_s, (v) => fmtNum(v, 1)) },
          { key: "every_s", label: "Every (s)", num: true, render: (r) => { const t = timingCells(r, minIv); return <span title={t.everyTitle}>{t.every}</span>; } },
          { key: "cv", label: "CV", num: true, render: (r) => { const t = timingCells(r, minIv); return <span title={t.cvTitle}>{t.cv}</span>; } },
          { key: "n_iv", label: "n", num: true, render: (r) => cell(r.n_iv) },
        ]} />
        {edgeNote && <div class="fp-small fp-muted">{edgeNote}</div>}
      </>}
    </div>
  );
}

export function useAsync(fn, deps) {
  const [state, set] = useState({ loading: true, data: null, error: null });
  useEffect(() => {
    let alive = true;
    set((s) => ({ ...s, loading: true, error: null }));
    Promise.resolve().then(fn).then((data) => alive && set({ loading: false, data, error: null }),
      (error) => alive && set({ loading: false, data: null, error }));
    return () => { alive = false; };
  }, deps);
  return state;
}
