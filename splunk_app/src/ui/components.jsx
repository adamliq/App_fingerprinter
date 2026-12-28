import { Fragment } from "preact";
import { useState, useMemo, useEffect, useLayoutEffect, useRef } from "preact/hooks";
import { fmtNum, fmtScore, fmtTime, fmtWhen, fmtBytes, fmtDur, copyText } from "./format.js";
import {
  LEVEL, EXEC_SHORT, QUALITY, BLOCKED_HELP, SCORE_HELP, ALLOWED_HELP, INTERVALS_HELP, isLegacyAnalysis, sessionMeasures, timingCells,
  DISPOSITION_OPTIONS, DISPOSITION_LABEL, NOTE_PLACEHOLDER, ACCEPT_HELP, UNDO_ACCEPT_TOAST, NO_SIGNALS, textsOf, analysisOf, capBoundaryLine,
  textOf, numberOf, labelIn, panelDoc, neighbourView, triageView, legacyTriageView,
  listedView, NOT_FLAGGED_SESSION,
  listingText, listedAria, listedGreyText, strengthText, greyNotesText, reasonText, coverageWords,
} from "./triage.js";
import { campaignPhrase } from "../engine/campaigns.js";

export { LEVEL, EXEC_SHORT, QUALITY, BLOCKED_HELP };

// panel: the panel of a split layout (useSplitPanel: Escape in it closes it)
export const Card = ({ title, sub, actions, children, style, panel = false }) => (
  <section class="fp-card" style={style} data-split-panel={panel ? "" : undefined}>
    {(title || actions) && <div class="fp-card-head"><h2>{title}</h2>{actions && <div class="fp-row">{actions}</div>}</div>}
    {sub && <p class="sub">{sub}</p>}
    {children}
  </section>
);

/**
 * A number with its label and note. With onClick it is a button (spec 2.1: reached with Tab, pressed with Enter or Space,
 * aria-pressed from `pressed`, a focus ring in both themes); without, a plain box as in 0.4.1.
 */
export const Tile = ({ label, value, note, onClick, pressed = false, title }) => (onClick
  ? <button type="button" class="fp-tile" aria-pressed={pressed ? "true" : "false"} title={title} onClick={onClick}>
      {/* spaces between the parts: a screen reader names the button "label value note" */}
      <span class="label">{label}</span>{" "}<span class="value">{value}</span>{note ? " " : null}{note && <span class="note">{note}</span>}
    </button>
  : <div class="fp-tile" title={title}><div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}</div>);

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
  return <StatusIcon v={labelIn(VERDICT, verdict) || { label: textOf(verdict) || "–", color: "var(--text-secondary)", icon: "" }} muted={muted} />;
}

/** The old 0–10 risk score of a run made by an older version. */
export function Risk({ score }) {
  const v = numberOf(score);
  const c = v >= 7 ? "var(--critical)" : v >= 3 ? "var(--serious)" : "var(--good)";
  return <span class="fp-risk"><b style={{ minWidth: "18px", textAlign: "right" }}>{v ?? "–"}</b><span class="bar"><i style={{ width: `${(v || 0) * 10}%`, background: c }} /></span></span>;
}

/** Attack-assessment level: likely (firewall-only), suspected, possible, no indication or unknown. */
export function Level({ level }) {
  return <StatusIcon v={labelIn(LEVEL, level) || { label: textOf(level) || "–", color: "var(--text-secondary)", icon: "" }} />;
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

/** The columns whose header is not wholly inside the table's visible box ({ left, right }), and the side each is on. */
export function columnsOutOfView(box, heads) {
  const out = [];
  for (const h of heads) {
    if (h.left < box.left - 1) out.push({ label: h.label, side: "left" });
    else if (h.right > box.right + 1) out.push({ label: h.label, side: "right" });
  }
  return out;
}
/** The line over a table wider than its box: which way to scroll, and the columns out of view. */
export function scrollHintText(hidden) {
  if (!hidden.length) return "";
  const sides = new Set(hidden.map((h) => h.side));
  const arrow = sides.size > 1 ? "↔" : sides.has("left") ? "←" : "→";
  return `${arrow} Scroll sideways for ${hidden.length === 1 ? "1 more column" : `${hidden.length} more columns`}: ${hidden.map((h) => h.label).join(", ")}`;
}

// steadyWidth tables: the widest natural width each has had, by key (the last few keys kept)
const steadyWidths = new Map();
const STEADY_KEYS = 8;
/** The table's natural width: as wide as it is with every column at its narrowest (its min-content), whatever box it is in. */
function naturalWidth(table) {
  const { width, minWidth } = table.style;
  table.style.width = "min-content";
  table.style.minWidth = "0px";
  const px = Math.ceil(table.getBoundingClientRect().width);
  table.style.width = width;
  table.style.minWidth = minWidth;
  return px;
}

/** The row of a DataTable (its data-row-key) inside `box`, the first in the page's order (the box's own table before a panel's), or null. */
export function rowIn(box, key) {
  if (!box || key === null || key === undefined) return null;
  const want = String(key), stack = [box];
  while (stack.length) {
    const n = stack.pop();
    if (n.nodeType === 1 && n.localName === "tr" && n.getAttribute("data-row-key") === want) return n;
    const kids = n.childNodes || [];
    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
  }
  return null;
}

// whether `el` is in a table (.fp-table-wrap) or a split layout's panel (data-split-panel) inside `box`
function inTableOrPanel(el, box) {
  for (let n = el; n && n !== box; n = n.parentNode) {
    if (n.nodeType !== 1) continue;
    if ((n.getAttribute("class") || "").split(/\s+/).includes("fp-table-wrap") || n.hasAttribute("data-split-panel")) return true;
  }
  return false;
}

// input types that take typed text: Escape there belongs to the field (a browser clears a search field with it)
const TEXT_INPUTS = new Set(["", "text", "search", "number", "email", "url", "tel", "password", "date", "datetime-local", "month", "time", "week"]);
/** Whether `el` is a field being typed in or chosen from (a text box, a text-like input, a select, editable text). */
export function isEditable(el) {
  if (!el || el.nodeType !== 1) return false;
  const name = el.localName;
  if (name === "textarea" || name === "select") return true;
  if (name === "input") return TEXT_INPUTS.has(String(el.getAttribute("type") || "").toLowerCase());
  for (let n = el; n && n.nodeType === 1; n = n.parentNode) {
    const ce = n.getAttribute("contenteditable");
    if (ce !== null) return ce !== "false";
  }
  return false;
}

// the split layout's own table (the first .fp-table outside its panel), where the focus goes when the row is not in it
function tableIn(box) {
  const stack = [box];
  while (stack.length) {
    const n = stack.shift();
    if (n.nodeType !== 1 || n.hasAttribute("data-split-panel")) continue;
    if (n.localName === "table" && (n.getAttribute("class") || "").split(/\s+/).includes("fp-table")) return n;
    stack.push(...(n.childNodes || []));
  }
  return null;
}

/**
 * The split layout's keyboard (spec 2.1): Escape in the table or the panel (marked data-split-panel) closes the panel
 * (close()) and gives the focus back to the row it shows (its key), which the click left focused; when that row is not in
 * the table (a filter hides it, or the session is not one of its rows), to the table itself, so the focus never falls to
 * the page. Put onKeyDown and ref on the box holding both. Escape elsewhere (the filter field) and in a field of the panel
 * (the disposition note being typed: closing the panel would throw the text away) is left alone.
 */
export function useSplitPanel(key, close) {
  const box = useRef(null);
  const onKeyDown = (e) => {
    if (e.key !== "Escape" || key === null || key === undefined || isEditable(e.target) || !inTableOrPanel(e.target, box.current)) return;
    e.preventDefault?.();
    const target = rowIn(box.current, key) || tableIn(box.current);
    close();
    target?.focus({ preventScroll: target.localName === "table" });
  };
  return { ref: box, onKeyDown };
}

/**
 * Sortable table. columns: [{key, label, num, nowrap, title, render(row), sort(row)}]; num and nowrap cells keep to one line.
 * Controlled (onSort given): the rows are shown as given, in the order of `sort` ({key, dir}) that the caller applied; each
 * header holds a button (reached with Tab, pressed with Enter or Space) that asks onSort for the next order, and the th
 * keeps aria-sort. Without onSort the table sorts its rows itself, as in 0.4.1. sortable false: plain headers.
 * A table wider than its box scrolls sideways and says so in a line over it (scrollHintText): a scroll bar alone is not
 * always drawn (overlay scroll bars), and a column cut at the edge looks like the last one.
 * steadyWidth (a key, for example a run's): the table keeps the widest natural width it has had for that key, also across
 * a remount, so rows that a filter hides or shows do not change its width, nor a layout sized to it (Anomalies).
 */
export function DataTable({ columns, rows, onRowClick, selectedKey, rowKey = (r) => r.session_id, maxHeight = 520, initialSort, steadyWidth = null,
                           sort: sortGiven = null, onSort = null, sortable = true, label }) {
  const [sortOwn, setSort] = useState(initialSort || null);
  const controlled = typeof onSort === "function";
  const sort = controlled ? sortGiven : sortOwn;
  const wrapRef = useRef(null), tableRef = useRef(null), headRefs = useRef([]), colsRef = useRef(columns), steadyRef = useRef(steadyWidth);
  colsRef.current = columns;
  steadyRef.current = steadyWidth;
  const [hidden, setHidden] = useState([]);
  const [minWidth, setMinWidth] = useState(() => (steadyWidth !== null && steadyWidths.get(steadyWidth)) || 0);
  // the widest natural width for the key: measured after each new set of rows and each change of the table's size
  const keepWidest = () => {
    const key = steadyRef.current, table = tableRef.current;
    if (key === null || !table || typeof table.getBoundingClientRect !== "function") return;
    const px = Math.max(steadyWidths.get(key) || 0, naturalWidth(table));
    steadyWidths.delete(key);
    steadyWidths.set(key, px);
    while (steadyWidths.size > STEADY_KEYS) steadyWidths.delete(steadyWidths.keys().next().value);
    setMinWidth(px);
  };
  useLayoutEffect(keepWidest, [rows, steadyWidth]);
  useEffect(() => {
    const wrap = wrapRef.current;
    if (!wrap || typeof ResizeObserver === "undefined") return undefined; // (the node tests' DOM lays nothing out)
    const measure = () => {
      const left = wrap.getBoundingClientRect().left + wrap.clientLeft;
      const heads = colsRef.current.map((c, i) => {
        const r = headRefs.current[i]?.getBoundingClientRect();
        return r ? { label: typeof c.label === "string" ? c.label : c.key, left: r.left, right: r.right } : null;
      }).filter(Boolean);
      const next = wrap.scrollWidth > wrap.clientWidth + 1 ? columnsOutOfView({ left, right: left + wrap.clientWidth }, heads) : [];
      setHidden((old) => (scrollHintText(old) === scrollHintText(next) ? old : next));
    };
    const ro = new ResizeObserver(() => { keepWidest(); measure(); });
    ro.observe(wrap);
    if (wrap.firstChild) ro.observe(wrap.firstChild);
    wrap.addEventListener("scroll", measure, { passive: true });
    measure();
    return () => { ro.disconnect(); wrap.removeEventListener("scroll", measure); };
  }, []);
  const sorted = useMemo(() => {
    if (!sort || controlled) return rows;
    const col = columns.find((c) => c.key === sort.key);
    const val = col?.sort || ((r) => r[sort.key]);
    return [...rows].sort((a, b) => {
      const x = val(a), y = val(b);
      const r = x === y ? 0 : x === null || x === undefined ? 1 : y === null || y === undefined ? -1 : x < y ? -1 : 1;
      return sort.dir === "asc" ? r : -r;
    });
  }, [rows, sort, columns, controlled]);
  const nextSort = (c) => ({ key: c.key, dir: sort?.key === c.key && sort.dir === "desc" ? "asc" : "desc" });
  const head = (c) => <>{c.title ? <Help title={c.title}>{c.label}</Help> : c.label}{sort?.key === c.key ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}</>;
  return (
    <>
    {hidden.length > 0 && <p class="fp-scroll-hint">{scrollHintText(hidden)}</p>}
    <div class="fp-table-wrap" ref={wrapRef} style={{ maxHeight: `${maxHeight}px` }}>
      {/* a table of rows that open something: tabIndex -1, not a tab stop, but the split layout can give it the focus when
          the row a panel showed is not in it (useSplitPanel) */}
      <table class="fp-table" ref={tableRef} aria-label={label} tabIndex={onRowClick ? -1 : undefined} style={steadyWidth !== null && minWidth ? { minWidth: `${minWidth}px` } : undefined}>
        <thead><tr>{columns.map((c, i) => (!sortable
          ? <th key={c.key} ref={(el) => { headRefs.current[i] = el; }} class={c.num ? "num" : ""}>{head(c)}</th>
          : controlled
          ? <th key={c.key} ref={(el) => { headRefs.current[i] = el; }} class={c.num ? "num" : ""} aria-sort={sort?.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
              <button type="button" class="fp-th-btn" onClick={() => onSort(nextSort(c))}>{head(c)}</button>
            </th>
          : <th key={c.key} ref={(el) => { headRefs.current[i] = el; }} class={c.num ? "num" : ""} style={{ cursor: "pointer" }} aria-sort={sort?.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
              onClick={() => setSort((s) => ({ key: c.key, dir: s?.key === c.key && s.dir === "desc" ? "asc" : "desc" }))}>
            {head(c)}
          </th>))}</tr></thead>
        <tbody>
          {sorted.map((r) => (
            <tr key={rowKey(r)} data-row-key={String(rowKey(r))} class={onRowClick ? "clickable" : ""} aria-selected={selectedKey && rowKey(r) === selectedKey ? "true" : "false"}
                onClick={onRowClick ? () => onRowClick(r) : undefined} tabIndex={onRowClick ? 0 : undefined}
                onKeyDown={onRowClick ? (e) => { if (e.key === "Enter") onRowClick(r); } : undefined}>
              {columns.map((c) => <td key={c.key} class={[c.num && "num", (c.num || c.nowrap) && "nowrap"].filter(Boolean).join(" ")}>{c.render ? c.render(r) : r[c.key]}</td>)}
            </tr>
          ))}
          {!sorted.length && <tr><td colSpan={columns.length} class="fp-muted" style={{ textAlign: "center", padding: "16px" }}>No rows</td></tr>}
        </tbody>
      </table>
    </div>
    </>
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
  const nb = neighbourView(hits);
  if (!nb.length) return <div class="fp-small fp-muted">{title}: none</div>;
  return (
    <div>
      <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>{title}</div>
      {nb.map((h) => (
        <div class="fp-nb" key={h.sid}>
          <span class="fp-scorebar" style={{ width: `${Math.max(2, (h.score ?? 0) * 60)}px` }} />
          <span class="score">{fmtScore(h.score)}</span>{" "}
          <button class="fp-link fp-mono" type="button" onClick={() => onOpen?.(h.sid)}>{h.sid}</button>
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
  return ap.expired ? `expired ${textOf(ap.expires)}: treated as not approved`
    : `${textOf(ap.purpose)} · owner ${textOf(ap.owner)} · expires ${textOf(ap.expires) || "never"} · still scored`;
}

/** The five-part triage (format 2): attack assessment, execution, evidence quality, impact and AI involvement. */
function Triage({ a }) {
  const t = triageView(a), ex = t.execution, q = t.quality;
  return (
    <>
      <h3>Triage ({t.backend})</h3>
      <dl class="fp-kv fp-triage">
        <dt>Attack assessment</dt>
        <dd>
          <div class="fp-row"><Level level={t.level} /><span>{t.label}</span><Score score={t.score} /></div>
          {t.none ? (t.notable && <p class="fp-small" style={{ margin: "4px 0 0" }}>{t.notable}</p>)
            : t.patterns.map((p, i) => (
              <div class="fp-pattern" key={`${p.key}|${i}`}>
                <b>{p.name}</b>
                <Bullets items={p.evidence} />
                {p.validate && <div class="fp-small fp-muted">Validate: {p.validate}</div>}
              </div>
            ))}
        </dd>
        <dt>Execution</dt>
        <dd>{ex.label}<Bullets items={ex.reasons} />{ex.note && <p class="fp-note">{ex.note}</p>}</dd>
        <dt>Evidence quality</dt>
        <dd>{q.text}<Bullets items={q.reasons} />{q.notChecked && <div class="fp-small fp-muted">{q.notChecked}</div>}</dd>
        <dt>Impact</dt><dd>{t.impact}</dd>
        <dt>AI involvement</dt><dd>{t.ai}</dd>
      </dl>
      {t.context.length > 0 && <><h3>Context</h3><Bullets items={t.context} /></>}
      {t.techniques.length > 0 && <div class="fp-small"><span class="fp-muted">ATT&CK (possible):</span> {t.techniques.join("; ")}</div>}
      {t.actions.length > 0 && <details class="fp-details"><summary>Recommended actions</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{t.actions.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
    </>
  );
}

/** The 0.3.0 triage block, for runs made by an older version: no dispositions, no LLM prompt. */
function LegacyTriage({ a }) {
  const t = legacyTriageView(a);
  return (
    <>
      <h3>Triage (older version)</h3>
      <div class="fp-row"><Verdict verdict={t.verdict} /><Risk score={t.risk} /></div>
      {t.summary && <p style={{ margin: "6px 0" }}>{t.summary}</p>}
      {t.factors.length > 0 && <ul style={{ margin: "4px 0 6px 18px", padding: 0 }}>{t.factors.map((f, i) => <li key={i}><b>+{f.modifier}</b> {f.text}</li>)}</ul>}
      {t.techniques.length > 0 && <div class="fp-small"><span class="fp-muted">ATT&CK:</span> {t.techniques.join("; ")}</div>}
      {t.actions.length > 0 && <details class="fp-details"><summary>Recommended actions</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{t.actions.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
    </>
  );
}

/**
 * What the Anomalies view's session panel does with an analyst's disposition and accept as normal (§6.7): set(sid, label,
 * note) - label null clears it; note undefined keeps the stored note -, accept(sid) and undo(sid). onChanged runs after the
 * baseline changed (the panel reloads). set resolves to true once the engine stored it, false when it refused (the error is
 * toasted). refuseBusy: the page's (app.jsx), asked before accept's question.
 */
export function analystActions({ engine, runOp, refuseBusy, toast, refreshDispositions, onChanged }) {
  return {
    async set(sid, label, note) {
      try {
        await engine.call("setDisposition", { sessionId: sid, label, note });
      } catch (e) { toast(e.message, "error"); return false; }
      // stored: a failed read back is shown as before, and the set still counts as done
      try { await refreshDispositions(); } catch (e) { toast(e.message, "error"); }
      return true;
    },
    async accept(sid) {
      // another operation runs: refused, with the words on why, before the question (runOp would refuse it after)
      if (refuseBusy() || !confirm(`${ACCEPT_HELP}\n\nAdd ${sid} to the baseline as normal behaviour?`)) return;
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
 * actions: analystActions (set resolves to whether the engine stored it).
 */
export function Disposition({ sid, entry, accepted, actions, future }) {
  const saved = entry?.note || "";
  const [note, setNote] = useState(saved);
  // another session's note when the session changes; for the same session the saved note (another tab saved one) replaces
  // the note only while it was not edited, as the forms' fields (drafts.js)
  const last = useRef({ sid, saved });
  useEffect(() => {
    const was = last.current;
    last.current = { sid, saved };
    setNote((n) => (was.sid !== sid || n === was.saved ? saved : n));
  }, [sid, saved]);
  // Clear removes the stored note with the label: the note box is emptied once the engine has done so, also when the note
  // was edited. A clear that fails keeps the box as it was, since the label and the note are still stored (emptied at
  // once, an empty note was then saved by the next label chosen, erasing the stored one).
  const shown = useRef(sid);
  shown.current = sid;
  // The box is edited when, for the session shown, it holds other text than the stored note it was last filled from (last,
  // which the effect above sets after the paint). An unedited box shows the stored note from the render that brings a new
  // one or another session on, and a label then leaves the stored note as it is, which another browser tab may have saved
  // after this page last read the notes; only an edited box is sent with a label. Compared with the stored note of that
  // render, the box's older text (empty, or the session shown before) counted as edited in the frame before the effect ran,
  // and a label chosen then sent it and erased the other tab's note. Opening a session reads the stored labels and notes
  // again (views/anomalies.jsx).
  const edited = () => last.current.sid === sid && note !== last.current.saved;
  const text = edited() ? note : saved;
  const choose = async (v) => {
    if (v !== "clear") { actions.set(sid, v, edited() ? note : undefined); return; }
    if ((await actions.set(sid, null)) && shown.current === sid) setNote("");
  };
  const label = entry?.label || null;
  const options = DISPOSITION_OPTIONS.map(([v, l, o]) => [v, l, future ? { disabled: true, title: future }
    : v === "clear" ? { disabled: !label, title: label ? "Remove the disposition and its note" : "No disposition to clear" } : o]);
  return (
    <>
      <h3>Disposition</h3>
      <div class="fp-row">
        <Seg value={label} options={options} onChange={choose} />
        {label && <span class="fp-small fp-muted">{DISPOSITION_LABEL[label]}{entry?.at ? ` · ${fmtWhen(entry.at)}` : ""}</span>}
      </div>
      <textarea class="fp-input fp-note-input" rows="2" maxLength={500} value={text} placeholder={NOTE_PLACEHOLDER}
                aria-label="Disposition note" onInput={(e) => setNote(e.target.value)} />
      <div class="fp-row" style={{ marginTop: "6px" }}>
        <button class="fp-btn sm" type="button" disabled={!!future || !label || text === saved}
                title={future || (!label ? "Choose a disposition first" : text === saved ? "The note has not changed" : undefined)} onClick={() => actions.set(sid, label, text)}>Save note</button>
        <span style={{ flex: 1 }} />
        {accepted ? <AcceptedLine sid={sid} accepted={accepted} actions={actions} future={future} />
          : <button class="fp-btn sm" type="button" disabled={!!future} title={future || ACCEPT_HELP} onClick={() => actions.accept(sid)}>Accept as normal</button>}
      </div>
    </>
  );
}

/** A signal's text, and its full details list when the text shows fewer of them. */
function Signal({ s }) {
  return (
    <div class="fp-sig"><span class="sev">{s.pillar} · sev {s.severity}</span>
      <span>{s.text}{s.more && <details class="fp-details"><summary>Details ({fmtNum(s.details.length)})</summary><Bullets items={s.details} /></details>}</span>
    </div>
  );
}

/** "By direction" / "By protocol" (D9, D12). */
function SplitTable({ head, rows }) {
  if (!rows.length) return "–";
  return (
    <table class="fp-table fp-mini">
      <thead><tr><th>{head}</th><th class="num">Flows</th><th class="num">Destinations</th><th class="num"><Help title={BLOCKED_HELP}>Blocked</Help></th><th class="num">Sent / received</th></tr></thead>
      <tbody>{rows.map((r) => <tr key={r.key}><td class="nowrap">{r.label}</td><td class="num nowrap">{fmtNum(r.flows)}</td><td class="num nowrap">{fmtNum(r.peers)}</td>
        <td class="num nowrap">{fmtNum(r.blocked)}</td><td class="num nowrap">{r.value}{r.note && <div class="fp-muted fp-cellnote">{r.note}</div>}</td></tr>)}</tbody>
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
      <dl class="fp-kv fp-measures">
        {rows.map((m) => (
          <Fragment key={m.label}>
            {/* a table takes the panel's whole width, under its label */}
            <dt class={m.table ? "wide" : undefined}>{m.help ? <Help title={m.title}>{m.label}</Help> : m.label}</dt>
            <dd class={m.table ? "wide" : undefined}>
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
/**
 * The session panel's "Patterns (not flagged)" block (spec 2.6): an unflagged session of the run whose signals match a
 * pattern (detail.listed: its keys, and whether detect found it from an approved source). Each pattern with its ceiling,
 * ATT&CK label, evidence and what to validate; never a level or a score: the session was not assessed.
 */
export function ListedPatterns({ listed, doc }) {
  const v = listedView(listed, doc);
  if (!v) return null;
  return (
    <div class="fp-listed" role="group" aria-label="Patterns (not flagged)">
      <h3>Patterns (not flagged)</h3>
      {v.rows.map((p) => (
        <div class="fp-pattern" key={p.key}>
          <b>{p.name}</b> <span class="fp-muted fp-small">({p.ceiling})</span>
          <div class="fp-small fp-muted">ATT&amp;CK: {p.attack}</div>
          {p.evidence.map((t, i) => <div class="fp-small" key={i}>{t}</div>)}
          {p.validate && <div class="fp-note">Validate: {p.validate}</div>}
        </div>
      ))}
      {v.approved && <div class="fp-small" style={{ marginTop: "6px" }}><span class="fp-tag" style={{ marginLeft: 0 }}>approved source</span></div>}
      <p class="fp-small fp-muted" style={{ margin: "6px 0 0" }}>{NOT_FLAGGED_SESSION}</p>
    </div>
  );
}

// ---- threat intel (spec 2.2, 2.5, 2.6, 2.8; WP8) ----
const INTEL_TAG = { color: "var(--fp-intel)", border: "1px solid var(--fp-intel)", background: "transparent", marginLeft: 0 };
/**
 * A threat-intel listing: the "listed" badge (a usable listing, permitted contact), "listed, blocked" (usable, attempted
 * only), or grey "listed (shared | common: {n} hosts | ignored | range)" (listed, not usable). state: "listed",
 * "listed_blocked" or "grey"; label and refKey: the listing's; notes: why it is not usable; common: its baseline hosts.
 */
export function IntelBadge({ state, label = "", refKey = "", notes = [], common = null }) {
  const what = listingText(label, refKey);
  if (state === "listed" || state === "listed_blocked") {
    const text = state === "listed" ? "listed" : "listed, blocked";
    return <span class="fp-tag" style={INTEL_TAG} role="img" title={`Listed: ${what}`} aria-label={state === "listed" ? listedAria(label, refKey) : `listed by threat intel, blocked: ${what}`}>{text}</span>;
  }
  return <span class="fp-muted fp-small" title={what ? `Listed: ${what}; not scored` : "Listed; not scored"}>{listedGreyText(notes, common)}</span>;
}

const ROLE_WORDS = { source: "listed source", contacted: "contacted", attempted: "attempted" };
const outcomeWords = (l) => (l.role === "source" ? (l.flows > l.blocked ? "permitted traffic" : "blocked")
  : l.outcome === "permitted" ? (l.rcvd > 0 ? `permitted, ${fmtBytes(l.rcvd)} received` : "permitted, nothing received") : "blocked");

/**
 * The session panel's Threat intel section (spec 2.6): the session's listed addresses (rpc_sessionDetail's intel: at most
 * 16 lines, then "and N more"), each with its role, outcome, flows and blocked, services, the listing, its strength, a grey
 * note for one that is not usable, and Events in Search between the session's source IP and the address; "not listed"
 * with the sources that were matched; "–" and the reason (off, a run made before 0.5.0).
 */
export function SessionIntel({ intel, env }) {
  if (!intel) return null;
  let body;
  if (!intel.lines) body = <div class="fp-small">– <span class="fp-muted">({reasonText(intel.reason)})</span></div>;
  else if (!intel.lines.length) {
    body = <div class="fp-small">not listed <span class="fp-muted">(checked in this session's flows: {(intel.sources || []).join(", ") || "threat intel"})</span></div>;
  } else {
    body = <>
      {intel.lines.map((l) => {
        const ref = (l.refs || []).find((r) => r.kind === "exact" && !r.shared && !r.ignored) || (l.refs || [])[0] || {};
        const grey = greyNotesText([l.shared && "shared", l.common && "common", l.ignored && "ignored", l.range && "range"].filter(Boolean),
          Array.isArray(l.common) ? l.common[0] : null);
        const strength = strengthText(ref);
        return (
          <div class="fp-small fp-intel-line" key={`${l.role}|${l.address}`} style={{ margin: "3px 0" }}>
            <span class="fp-mono">{l.address}</span> <span class="fp-muted">({ROLE_WORDS[l.role] || l.role})</span>: {outcomeWords(l)}, {fmtNum(l.flows)} flows
            {l.blocked > 0 && `, ${fmtNum(l.blocked)} blocked`}{l.services?.length > 0 && <>, <span class="fp-mono">{l.services.join(", ")}</span></>}
            {" · "}{listingText(ref.label, ref.key) || "listed"}{strength && ` (${strength})`}
            {(l.refs || []).length > 1 && <span class="fp-muted"> +{fmtNum(l.refs.length - 1)} more {l.refs.length === 2 ? "entry" : "entries"}</span>}
            {!l.usable && <span class="fp-muted"> · {grey ? `${grey}: ` : ""}not scored</span>}
            {env?.inSplunk && l.spl && Number.isFinite(l.first) && <>{" "}<a class="fp-btn sm" href={env.searchUrl(l.spl, Math.floor(l.first) - 60, Math.ceil(l.last ?? l.first) + 60)}
              target="_blank" rel="noopener" title={`Raw events between the session's source IP and ${l.address}`}>Events in Search</a></>}
          </div>
        );
      })}
      {intel.more > 0 && <div class="fp-small fp-muted">and {fmtNum(intel.more)} more</div>}
      <div class="fp-small fp-muted">Matched in this session's flows ({(intel.sources || []).join(", ")}); the run's contacts: {coverageWords(intel.coverage)}. A listing is reputation, not behaviour.</div>
    </>;
  }
  return <div class="fp-intel" role="group" aria-label="Threat intel"><h3>Threat intel</h3>{body}</div>;
}

/** The session panel's Campaign line (spec 2.6, WP4): "Part of R2: 4 source IPs share 185.220.101.47"; null without one. */
export function campaignLine(c) {
  return c && typeof c.id === "string" && c.id ? `Part of ${c.id}: ${campaignPhrase(c)}` : null;
}

export function SessionPanel({ detail, onOpen, env, toast, engine, onShowGraph, onShowSource = null, onShowCampaign = null, cfg, legacy = false, dispositions = null, actions = null, future = null }) {
  if (!detail) return <Empty title="Select a session">Pick a row to see its fingerprint, key signals and nearest baseline sessions.</Empty>;
  const { doc, anomaly, neighbours, spl, collection, clusterEvidence } = detail;
  const raw = anomaly?.analysis || doc?.analysis;
  const a = analysisOf(raw);
  const old = legacy || isLegacyAnalysis(a);
  // what the panel shows of the document: its strings and numbers only (an imported bundle's documents can hold anything)
  const d = panelDoc(doc);
  const { sid, signals, edges, edgeNote } = d;
  const ann = anomaly?.annotations;
  const minIv = cfg?.min_timing_intervals ?? 5;
  const cell = (v, f = (x) => x) => (numberOf(v) === null ? "–" : f(v));
  // a cap-boundary session of the run: which OUTLIER threshold it was compared with
  const capLine = capBoundaryLine(doc, detail.thresholds);
  const campLine = old ? null : campaignLine(anomaly?.campaign);
  return (
    <div>
      <div class="fp-card-head">
        <h2 class="fp-mono" style={{ fontSize: "13.5px" }} tabIndex={-1}>{sid}</h2>
        <div class="fp-row">
          {env?.inSplunk && d.start !== null && <a class="fp-btn sm" href={env.searchUrl(spl, Math.floor(d.start) - 60, Math.ceil(d.end ?? d.start) + 60)} target="_blank" rel="noopener">Events in Search</a>}
          {anomaly && !old && <CopyButton label="Copy LLM prompt (optional second opinion)" toast={toast} text={async () => (await engine.call("prompt", { sessionId: sid })).prompt} />}
          {onShowGraph && collection === "live" && <button class="fp-btn sm" type="button" onClick={() => onShowGraph(d.entity)}>Show source IP in graph</button>}
          {onShowSource && collection === "live" && d.entity && <button class="fp-btn sm" type="button" onClick={() => onShowSource(d.entity)}>Source IP in Threat IPs</button>}
        </div>
      </div>
      <dl class="fp-kv" style={{ margin: "8px 0" }}>
        <dt>Source IP</dt><dd>{d.entity || "–"}</dd>
        {ann?.asset_role && <><dt>Asset role</dt><dd>{textOf(ann.asset_role.role)} ({textOf(ann.asset_role.cidr)})</dd></>}
        {ann?.approved_source && <><dt>Approved source</dt><dd>{approvedLine(ann.approved_source)}</dd></>}
        <dt>Window</dt><dd>{fmtTime(d.start)} → {fmtTime(d.end)}</dd>
        <dt>Collection</dt><dd>{collection === "live" ? "last detection run" : "baseline"}</dd>
        {doc.types !== undefined && <><dt>Result</dt><dd><TypeBadges types={doc.types} />
          {capLine && <div class="fp-small fp-muted">{capLine}</div>}</dd></>}
        {doc.nn_score !== undefined && <><dt>NN similarity</dt><dd>{fmtScore(doc.nn_score)} (own history {fmtScore(doc.own_history_score)})</dd></>}
        {anomaly?.cluster && <><dt>Cluster</dt><dd>{clusterLine(anomaly.cluster, clusterEvidence)}</dd></>}
        {campLine && <><dt>Campaign</dt><dd>{onShowCampaign
          ? <button type="button" class="fp-link" onClick={() => onShowCampaign(anomaly.campaign.id)}>{campLine}</button> : campLine}</dd></>}
      </dl>
      {a && (isLegacyAnalysis(a) ? <LegacyTriage a={a} /> : <Triage a={a} />)}
      {collection === "live" && <SessionIntel intel={detail.intel} env={env} />}
      {!anomaly && collection === "live" && <ListedPatterns listed={detail.listed} doc={doc} />}
      {actions && (anomaly && !old
        ? <Disposition sid={sid} entry={dispositions?.entries?.[sid] || null} accepted={detail.accepted || null} actions={actions} future={future} />
        // accepted, and no longer an anomaly once re-scored (or not one of this run): Undo stays reachable
        : detail.accepted && <div class="fp-row" style={{ margin: "8px 0" }}><AcceptedLine sid={sid} accepted={detail.accepted} actions={actions} future={future} /></div>)}
      <h3>Key signals</h3>
      {signals.length ? signals.map((s, i) => <Signal s={s} key={i} />)
        : <div class="fp-muted fp-small">{NO_SIGNALS}</div>}
      <Measures features={doc.features} minIntervals={minIv} />
      <h3>Fingerprint (what was embedded)</h3>
      <pre class="fp-pre">{d.text || "–"}</pre>
      <h3>Nearest baseline sessions (vector DB)</h3>
      {neighbours ? <>
        <Neighbours title="Any source IP" hits={neighbours.any} onOpen={onOpen} />
        <Neighbours title="Same source IP (own history)" hits={neighbours.same_host} onOpen={onOpen} />
        <Neighbours title="Other source IPs" hits={neighbours.other_hosts} onOpen={onOpen} />
      </> : <div class="fp-muted">–</div>}
      {edges.length > 0 && <>
        <h3>Connections (top {edges.length})</h3>
        <DataTable rowKey={(r) => `${r.dst}|${r.service}`} maxHeight={300} rows={edges} columns={[
          { key: "dst", label: "Peer", render: (r) => <span class="fp-mono">{r.dst}</span> },
          { key: "service", label: "Service", nowrap: true },
          { key: "internal", label: "Scope", render: (r) => (r.internal ? "internal" : "external") },
          { key: "flows", label: "Flows", num: true, render: (r) => cell(r.flows) },
          // bytes before the permitted and blocked counts: a narrow panel scrolls sideways for the columns after the first few
          { key: "sent", label: "Sent", num: true, render: (r) => fmtBytes(r.sent) },
          { key: "rcvd", label: "Rcvd", num: true, render: (r) => fmtBytes(r.rcvd) },
          { key: "allowed", label: "Allowed", num: true, title: ALLOWED_HELP, render: (r) => cell(r.allowed) },
          { key: "blocked", label: "Blocked", num: true, title: BLOCKED_HELP, render: (r) => cell(r.blocked) },
          { key: "offset_s", label: "+s first", num: true, render: (r) => cell(r.offset_s, (v) => fmtNum(v, 1)) },
          { key: "last_s", label: "+s last", num: true, render: (r) => cell(r.last_s, (v) => fmtNum(v, 1)) },
          { key: "every_s", label: "Every (s)", num: true, render: (r) => { const t = timingCells(r, minIv); return <span title={t.everyTitle}>{t.every}</span>; } },
          { key: "cv", label: "CV", num: true, render: (r) => { const t = timingCells(r, minIv); return <span title={t.cvTitle}>{t.cv}</span>; } },
          { key: "n_iv", label: "Intervals", num: true, title: INTERVALS_HELP, render: (r) => cell(r.n_iv) },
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

/**
 * A view's own long engine operation (the Network graph's layout, the Embedding map's projection), asked for when the view
 * opens or by its buttons: ask(args). While another long operation runs (busyNow(), its name: detection, a Splunk load, a
 * settings save, the run's export...), the engine would refuse it (busy.js), so it waits, and waiting is that operation's
 * name (the view says so); once it has ended (idle), the last request made runs: start(args), the view's latest start,
 * which runs the operation with runOp(..., { waits: true }) unless there is nothing left to draw (a clear ran meanwhile).
 * One that runOp refuses all the same (another started first) waits again; another failure is runOp's to report. Nothing
 * runs once the view is closed.
 */
export function useViewOp(busyNow, idle, start) {
  const latest = useRef(0), open = useRef(true), startNow = useRef(start);
  startNow.current = start;
  const [waiting, setWaiting] = useState(null);
  useEffect(() => () => { open.current = false; }, []);
  const ask = async (args = {}) => {
    const n = ++latest.current;
    const other = busyNow();
    if (other) setWaiting(other);
    await idle();
    if (n !== latest.current || !open.current) return; // a later request, or the view closed
    setWaiting(null);
    try {
      await startNow.current(args);
    } catch (e) {
      if (e?.name === "BusyError" && n === latest.current && open.current) ask(args);
    }
  };
  return { ask, waiting };
}
