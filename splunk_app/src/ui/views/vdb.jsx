// Inspector for the in-browser vector database: what is stored, how sparse it
// is, query-by-example with metadata filters, threshold tuning and upkeep.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Tile, DataTable, Seg, useAsync } from "../components.jsx";
import { Chart, histogramOption, simpleBarsOption, themeVars } from "../charts.jsx";
import { fmtNum, fmtBytes, fmtScore, fmtTime, fmtWhen, download } from "../format.js";
import { BUNDLE_SUB, capTuneText, neighbourView, tuneBlock, applyBlock, maintenanceBlocks, blockedNote, STORAGE_HELP, tuneParams, TUNE_RANGES } from "../triage.js";
import { appliedThresholds } from "../../engine/config.js";
import { CAP_TUNE_MIN } from "../../engine/detect.js";

function nnzHist(pairs) {
  if (!pairs?.length) return { lo: 0, hi: 1, counts: [] };
  const lo = pairs[0][0], hi = pairs[pairs.length - 1][0] + 1;
  const counts = new Array(hi - lo).fill(0);
  for (const [n, c] of pairs) counts[n - lo] = c;
  return { lo, hi, counts };
}

function QueryConsole() {
  const { engine, run, toast, openSession } = useContext(Ctx);
  const suggestions = useMemo(() => (run ? run.anomalies.slice(0, 50).map((a) => a.session_id) : []), [run]);
  const [form, setForm] = useState({ sessionId: suggestions[0] || "", collection: "baseline", k: 10, filter: "none", host: "", minScore: "", after: "", before: "" });
  const [res, setRes] = useState(null);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));
  const go = async (e) => {
    e?.preventDefault();
    if (!form.sessionId) { toast("Enter a session id (source IP@YYYYMMDDTHHMMSSZ)", "warn"); return; }
    const host = form.host || form.sessionId.split("@")[0];
    const toEpoch = (v) => (v ? Date.parse(`${v}Z`) / 1000 : undefined);
    try {
      setRes(await engine.call("query", {
        sessionId: form.sessionId.trim(), collection: form.collection, k: Number(form.k) || 10,
        excludeEntity: form.filter === "exclude" ? host : undefined, onlyEntity: form.filter === "only" ? host : undefined,
        minScore: form.minScore === "" ? undefined : Number(form.minScore), after: toEpoch(form.after), before: toEpoch(form.before),
      }));
    } catch (err) { toast(err.message, "error"); }
  };
  return (
    <Card title="Query by example" sub="Take one stored session's vector and search the database for its nearest neighbours, optionally filtered by source IP and time. Exact cosine search over the sparse inverted index - no approximation.">
      <form onSubmit={go}>
        <div class="fp-row">
          <label class="fp-field" style={{ flex: "2 1 260px" }}>Session id
            <input class="fp-mono" list="fp-sid-list" value={form.sessionId} onInput={set("sessionId")} placeholder="10.10.1.15@20250101T101500Z" />
            <datalist id="fp-sid-list">{suggestions.map((s) => <option key={s} value={s} />)}</datalist>
          </label>
          <label class="fp-field">Search in<select value={form.collection} onChange={set("collection")}><option value="baseline">baseline</option><option value="live">last run</option></select></label>
          <label class="fp-field">k<input type="number" min="1" max="500" value={form.k} onInput={set("k")} style={{ width: "70px" }} /></label>
          <label class="fp-field">Source IP filter<select value={form.filter} onChange={set("filter")}><option value="none">any source IP</option><option value="only">only this source IP</option><option value="exclude">other source IPs</option></select></label>
          {form.filter !== "none" && <label class="fp-field">Source IP<input value={form.host} onInput={set("host")} placeholder="(the session's)" style={{ width: "130px" }} /></label>}
        </div>
        <div class="fp-row">
          <label class="fp-field">Min similarity<input type="number" step="0.01" min="-1" max="1" value={form.minScore} onInput={set("minScore")} style={{ width: "90px" }} /></label>
          <label class="fp-field">After (UTC)<input type="datetime-local" value={form.after} onInput={set("after")} /></label>
          <label class="fp-field">Before (UTC)<input type="datetime-local" value={form.before} onInput={set("before")} /></label>
          <button class="fp-btn primary" type="submit" style={{ alignSelf: "flex-end" }}>Search</button>
        </div>
      </form>
      {res && (
        <div style={{ marginTop: "10px" }}>
          <div class="fp-small fp-muted" style={{ marginBottom: "6px" }}>{res.hits.length} hits from {fmtNum(res.searched)} vectors in {res.ms < 0.1 ? "< 0.1" : res.ms.toFixed(1)} ms · query vector has {res.query.nnz} non-zero dimensions</div>
          {/* the hits carry the stored documents' fields, which an imported bundle can fill with anything (neighbourView) */}
          <DataTable rows={neighbourView(res.hits)} rowKey={(h) => h.sid} maxHeight={360} onRowClick={(h) => form.collection === "live" && openSession(h.sid)} columns={[
            { key: "score", label: "Similarity", num: true, render: (h) => <><span class="fp-scorebar" style={{ width: `${Math.max(2, (h.score ?? 0) * 50)}px` }} />{fmtScore(h.score)}</> },
            { key: "session", label: "Session", sort: (h) => h.sid, render: (h) => <span class="fp-mono">{h.sid}</span> },
            { key: "start", label: "Start", sort: (h) => h.start, nowrap: true, render: (h) => fmtTime(h.start) },
            { key: "text", label: "Fingerprint", sort: (h) => h.text || "", render: (h) => <span class="fp-small fp-muted" style={{ display: "block", maxWidth: "520px", maxHeight: "3em", overflow: "hidden" }}>{h.text}</span> },
          ]} />
        </div>
      )}
    </Card>
  );
}

export function TuneCard() {
  const { status, runOp, refuseBusy, engine, refresh, toast, theme } = useContext(Ctx);
  const t = status.tune;
  // too small a baseline, one from an older version, data a newer version wrote, or a baseline another tab changed
  const blocked = tuneBlock(status, "Run tuning");
  const noApply = applyBlock(status); // another tab changed the baseline: the engine refuses Apply
  // the fields as typed, each keystroke (text: a number kept here was written back into the focused field at the next
  // render, so "0." became "0" and 0.05 was sent as 5); read as numbers, and checked against their ranges, by Run tuning
  const [params, setParams] = useState(() => ({ outlierPct: String(t?.params?.outlierPct ?? 0.5), margin: String(t?.params?.margin ?? 0.02) }));
  const set = (k) => (e) => setParams((p) => ({ ...p, [k]: e.target.value }));
  const runTuning = () => {
    const p = tuneParams(params);
    if (p.error) { toast(p.error, "error"); return; }
    runOp("tune", p.params).catch(() => {});
  };
  const opts = useMemo(() => (t ? {
    loo: histogramOption({ hist: t.loo_hist, thresholds: { outlier: status.cfg.outlier_threshold }, logY: true, xName: "Leave-one-out NN similarity (baseline vs rest of baseline)" }),
    cross: histogramOption({ hist: t.cross_hist, thresholds: { cluster: status.cfg.cluster_threshold }, logY: true, xName: "Best similarity to another source IP's session", color: themeVars().s3 }),
  } : null), [t, status.cfg.outlier_threshold, status.cfg.cluster_threshold, theme]);
  return (
    <Card title="Threshold tuning" sub={`Each baseline session is removed in turn and searched against the rest. OUTLIER threshold = a low percentile of those scores minus a margin, from the sessions that do not start just after a session-cap boundary; those cap-boundary sessions get their own threshold the same way when the baseline has at least ${CAP_TUNE_MIN}. Similarity across source IPs is shown for reference: every fleet has near-identical sessions on different source IPs, so it cannot set the CLUSTER threshold (clusters also need key signals and no near-exact baseline match).`}>
      <div class="fp-row">
        <label class="fp-field">Outlier percentile<input type="number" step="0.1" min={TUNE_RANGES.outlierPct[1]} max={TUNE_RANGES.outlierPct[2]} value={params.outlierPct} onInput={set("outlierPct")} /></label>
        <label class="fp-field">Margin<input type="number" step="0.01" min={TUNE_RANGES.margin[1]} max={TUNE_RANGES.margin[2]} value={params.margin} onInput={set("margin")} /></label>
        <button class="fp-btn" type="button" style={{ alignSelf: "flex-end" }} disabled={!!blocked} title={blocked || undefined} onClick={runTuning}>Run tuning</button>
        {blocked && <span class="fp-small fp-muted" style={{ alignSelf: "flex-end" }}>{blocked}</span>}
        {t && <button class="fp-btn primary" type="button" style={{ alignSelf: "flex-end" }} disabled={!!noApply} title={noApply || undefined} onClick={async () => {
          if (refuseBusy()) return;
          try {
            await engine.call("setConfig", { cfg: appliedThresholds(t) });
          } catch (e) { toast(e.message, "error"); await refresh(); return; }
          await refresh(); toast("Suggested thresholds applied - re-score the last run to see the effect");
        }}>Apply suggestion</button>}
      </div>
      {t ? <>
        <p class="fp-small" style={{ margin: "10px 0 0" }}>
          Tuned {fmtWhen(t.at)} on {fmtNum(t.sampled)} of {fmtNum(t.baseline_sessions)} sessions. Suggested OUTLIER <b>{t.suggested_outlier_threshold}</b> (current {status.cfg.outlier_threshold});
          CLUSTER stays at {status.cfg.cluster_threshold}. {capTuneText(t, status.cfg)}
        </p>
        <div class="fp-grid cols-2" style={{ marginTop: "8px" }}>
          <Chart height={240} option={opts.loo} label="Histogram of leave-one-out similarity" />
          <Chart height={240} option={opts.cross} label="Histogram of similarity across source IPs" />
        </div>
      </> : <p class="fp-muted fp-small" style={{ marginTop: "10px" }}>Not tuned yet.</p>}
    </Card>
  );
}

export function VectorDbView() {
  const { engine, status, runOp, refuseBusy, refresh, toast, run, theme } = useContext(Ctx);
  const maint = maintenanceBlocks(status, run); // why Export and Clear last run are disabled
  const [coll, setColl] = useState("baseline");
  const [rev, setRev] = useState(0);
  const st = useAsync(() => engine.call("vdbStats"), [status.baseline.sessions, run?.at, rev]);
  const s = st.data?.[coll];
  const charts = useMemo(() => (s ? {
    nnz: simpleBarsOption({ hist: nnzHist(s.nnz_histogram), xName: "non-zero dimensions per vector", yName: "vectors" }),
    post: simpleBarsOption({ hist: s.posting_hist, xName: "posting-list length (vectors per dimension)", yName: "dimensions", logX: true }),
  } : null), [s, theme]);
  const [importing, setImporting] = useState(false);

  return (
    <div class="fp-steps">
      <Card title="Vector database" sub="A sparse vector store written for this app: CSR rows plus an inverted index, exact cosine search with source IP and time filters, persisted as chunked typed arrays in IndexedDB (per Splunk user, in this browser). Nothing leaves the browser."
            actions={<Seg value={coll} options={[["baseline", "Baseline"], ["live", "Last run"]]} onChange={setColl} />}>
        {st.data && s ? <>
          <div class="fp-tiles">
            <Tile label="Vectors" value={fmtNum(s.rows)} note={`${fmtNum(s.entities)} source IPs${s.deleted ? ` · ${fmtNum(s.deleted)} deleted` : ""}`} />
            <Tile label="Dimensions" value={fmtNum(s.dim)} note={`${fmtNum(s.dims_used)} in use`} />
            <Tile label="Non-zeros / vector" value={fmtNum(s.avg_nnz, 1)} note={`min ${s.min_nnz} · max ${s.max_nnz} · density ${(100 * s.density).toFixed(2)}%`} />
            <Tile label="Vector bytes" value={fmtBytes(s.vector_bytes)} note={`dense would be ${fmtBytes(s.dense_equivalent_bytes)}`} />
            <Tile label="Longest posting list" value={fmtNum(s.longest_posting)} note="vectors sharing one dimension" />
            {/* the whole site's storage in this browser profile (navigator.storage.estimate): every Splunk user's data */}
            <div title={STORAGE_HELP}><Tile label="Browser storage (this site, all users)" value={st.data.storage ? fmtBytes(st.data.storage.usage) : "–"} note={st.data.storage ? `of ${fmtBytes(st.data.storage.quota)} quota · ${st.data.persistent ? "IndexedDB" : "memory only"}` : st.data.backend} /></div>
          </div>
          {s.rows > 0 && <div class="fp-grid cols-2">
            <Chart height={220} option={charts.nnz} label="Histogram of non-zeros per vector" />
            <Chart height={220} option={charts.post} label="Histogram of posting-list lengths" />
          </div>}
          {st.data.collections?.length > 0 && <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
            Saved in IndexedDB: {st.data.collections.map((c) => `${c.name} - ${fmtNum(c.rows)} vectors, ${fmtBytes(c.bytes)}, saved ${fmtWhen(c.saved)}`).join(" · ")}</p>}
        </> : <div class="fp-muted">{st.error ? st.error.message : "Loading…"}</div>}
      </Card>

      <QueryConsole />
      <TuneCard />

      <Card title="Maintenance" sub={BUNDLE_SUB}>
        <div class="fp-row">
          <button class="fp-btn" type="button" disabled={!!maint.export} title={maint.export || undefined} onClick={async () => {
            const r = await runOp("exportBundle", {}, { refreshAfter: false }).catch(() => null);
            if (r) download(`fortiprint-baseline-${new Date().toISOString().slice(0, 10)}.fpvdb`, r.data);
          }}>Export baseline bundle</button>
          <label class="fp-btn" style={{ display: "inline-block" }}>{importing ? "Importing…" : "Import bundle…"}
            <input type="file" accept=".fpvdb" style={{ display: "none" }} onChange={async (e) => {
              const f = e.target.files[0]; e.target.value = "";
              if (!f) return;
              setImporting(true);
              try { await runOp("importBundle", { data: await f.arrayBuffer() }); toast("Baseline imported"); setRev((x) => x + 1); } catch { /* toast shown */ } finally { setImporting(false); }
            }} />
          </label>
          <span style={{ flex: 1 }} />
          {/* runOp toasts a failure, or why it does not run now */}
          <button class="fp-btn" type="button" disabled={!!maint.clearRun} title={maint.clearRun || undefined} onClick={async () => {
            if (await runOp("clear", { what: "run" }).then(() => true, () => false)) { setRev((x) => x + 1); toast("Last run cleared"); }
          }}>Clear last run</button>
          <button class="fp-btn danger" type="button" onClick={async () => {
            if (refuseBusy() || !confirm("Delete the baseline, profiles, last run and settings stored in this browser?")) return;
            if (!await runOp("clear", { what: "all" }).then(() => true, () => false)) return;
            setRev((x) => x + 1); await refresh(); toast("Local database cleared");
          }}>Clear everything</button>
        </div>
        {blockedNote(maint.export, maint.clearRun) && <p class="fp-small fp-muted" style={{ margin: "6px 0 0" }}>{blockedNote(maint.export, maint.clearRun)}</p>}
      </Card>
    </div>
  );
}
