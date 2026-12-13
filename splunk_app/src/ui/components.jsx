import { useState, useMemo, useEffect } from "preact/hooks";
import { fmtNum, fmtScore, fmtTime, fmtBytes, copyText } from "./format.js";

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
export const TypeBadges = ({ types }) => (types?.length ? <span class="fp-row" style={{ gap: "4px", display: "inline-flex" }}>{types.map((t) => <TypeBadge type={t} key={t} />)}</span> : <span class="fp-muted">normal</span>);

const VERDICT = {
  likely_malicious: { label: "Likely malicious", color: "var(--critical)", icon: "M8 1l7 13H1z M8 6v4 M8 11.5v.5" },
  suspicious: { label: "Suspicious", color: "var(--serious)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M8 4.5v4.5 M8 11v.5" },
  benign: { label: "Benign", color: "var(--good)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M4.8 8.2l2.2 2.2 4.2-4.6" },
};
/** Status = icon + label + colour, never colour alone. */
export function Verdict({ verdict }) {
  const v = VERDICT[verdict] || { label: verdict || "–", color: "var(--text-secondary)", icon: "" };
  return (
    <span class="fp-verdict" style={{ color: "var(--text-primary)" }}>
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke={v.color} stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={v.icon} /></svg>
      {v.label}
    </span>
  );
}

export function Risk({ score }) {
  const c = score >= 7 ? "var(--critical)" : score >= 3 ? "var(--serious)" : "var(--good)";
  return <span class="fp-risk"><b style={{ minWidth: "18px", textAlign: "right" }}>{score ?? "–"}</b><span class="bar"><i style={{ width: `${(score || 0) * 10}%`, background: c }} /></span></span>;
}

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
            {c.label}{sort?.key === c.key ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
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

export function Seg({ value, options, onChange }) {
  return <span class="fp-seg" role="group">{options.map(([v, label]) => (
    <button type="button" key={v} aria-pressed={value === v ? "true" : "false"} onClick={() => onChange(v)}>{label}</button>))}</span>;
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

/** Everything about one session: verdict, signals, fingerprint, vector-DB neighbours, edges. */
export function SessionPanel({ detail, onOpen, env, toast, engine, onShowGraph }) {
  if (!detail) return <Empty title="Select a session">Pick a row to see its fingerprint, key signals and nearest baseline sessions.</Empty>;
  const { doc, anomaly, neighbours, spl, collection } = detail;
  const a = anomaly?.analysis || doc?.analysis;
  const sid = doc?.session_id;
  return (
    <div>
      <div class="fp-card-head">
        <h2 class="fp-mono" style={{ fontSize: "13.5px" }}>{sid}</h2>
        <div class="fp-row">
          {env?.inSplunk && <a class="fp-btn sm" href={env.searchUrl(spl, Math.floor(doc.start) - 60, Math.ceil(doc.end || doc.start) + 60)} target="_blank" rel="noopener">Raw events in Search</a>}
          {anomaly && <CopyButton label="Copy LLM prompt" toast={toast} text={async () => (await engine.call("prompt", { sessionId: sid })).prompt} />}
          {onShowGraph && collection === "live" && <button class="fp-btn sm" type="button" onClick={() => onShowGraph(doc.entity)}>Show host in graph</button>}
        </div>
      </div>
      <dl class="fp-kv" style={{ margin: "8px 0" }}>
        <dt>Host</dt><dd>{doc.entity}</dd>
        <dt>Window</dt><dd>{fmtTime(doc.start)} → {fmtTime(doc.end)}</dd>
        <dt>Collection</dt><dd>{collection === "live" ? "last detection run" : "baseline"}</dd>
        {doc.types !== undefined && <><dt>Result</dt><dd><TypeBadges types={doc.types} /></dd></>}
        {doc.nn_score !== undefined && <><dt>NN similarity</dt><dd>{fmtScore(doc.nn_score)} (own history {fmtScore(doc.own_history_score)})</dd></>}
        {anomaly?.cluster && <><dt>Cluster</dt><dd>{anomaly.cluster.id}: {anomaly.cluster.hosts.length} hosts, similarity {anomaly.cluster.min_similarity}–{anomaly.cluster.max_similarity}</dd></>}
      </dl>
      {a && (
        <>
          <h3>Triage ({a.backend})</h3>
          <div class="fp-row"><Verdict verdict={a.verdict} /><Risk score={a.risk_score} /></div>
          <p style={{ margin: "6px 0" }}>{a.summary}</p>
          {a.risk_factors?.length > 0 && <ul style={{ margin: "4px 0 6px 18px", padding: 0 }}>{a.risk_factors.map((f, i) => <li key={i}><b>+{f.score_modifier}</b> {f.explanation}</li>)}</ul>}
          {a.attack_techniques?.length > 0 && <div class="fp-small"><span class="fp-muted">ATT&CK:</span> {a.attack_techniques.join("; ")}</div>}
          {a.recommended_actions?.length > 0 && <details class="fp-details"><summary>Recommended actions</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{a.recommended_actions.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
        </>
      )}
      <h3>Key signals</h3>
      {doc.signals?.length ? doc.signals.map((s, i) => (
        <div class="fp-sig" key={i}><span class="sev">{s.pillar || "signal"} · sev {s.severity ?? "?"}</span><span>{s.text || s.kind}</span></div>
      )) : <div class="fp-muted fp-small">None - the session matched this host's history.</div>}
      <h3>Fingerprint (what was embedded)</h3>
      <pre class="fp-pre">{doc.text}</pre>
      <h3>Nearest baseline sessions (vector DB)</h3>
      {neighbours ? <>
        <Neighbours title="Any host" hits={neighbours.any} onOpen={onOpen} />
        <Neighbours title="Same host (own history)" hits={neighbours.same_host} onOpen={onOpen} />
        <Neighbours title="Other hosts" hits={neighbours.other_hosts} onOpen={onOpen} />
      </> : <div class="fp-muted">–</div>}
      {doc.edges?.length > 0 && <>
        <h3>Connections (top {doc.edges.filter((e) => !e.note).length})</h3>
        <DataTable rowKey={(r) => `${r.dst}|${r.service}|${r.note || ""}`} maxHeight={300}
          rows={doc.edges.filter((e) => !e.note)} columns={[
            { key: "dst", label: "Peer", render: (r) => <span class="fp-mono">{r.dst}</span> },
            { key: "service", label: "Service" },
            { key: "internal", label: "Scope", render: (r) => (r.internal ? "internal" : "external") },
            { key: "flows", label: "Flows", num: true },
            { key: "blocked", label: "Blocked", num: true },
            { key: "sent", label: "Sent", num: true, render: (r) => fmtBytes(r.sent) },
            { key: "rcvd", label: "Rcvd", num: true, render: (r) => fmtBytes(r.rcvd) },
            { key: "offset_s", label: "+s", num: true, render: (r) => fmtNum(r.offset_s, 1) },
          ]} />
        {doc.edges.some((e) => e.note) && <div class="fp-small fp-muted">{doc.edges.find((e) => e.note).note}</div>}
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
