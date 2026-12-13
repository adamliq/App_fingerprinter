// Inspector for the in-browser vector database: what is stored, how sparse it
// is, query-by-example with metadata filters, threshold tuning and upkeep.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Tile, DataTable, Seg, useAsync } from "../components.jsx";
import { Chart, histogramOption, simpleBarsOption, themeVars } from "../charts.jsx";
import { fmtNum, fmtBytes, fmtScore, fmtTime, fmtWhen, download } from "../format.js";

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
    if (!form.sessionId) { toast("Enter a session id (host@YYYYMMDDTHHMMSSZ)", "warn"); return; }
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
    <Card title="Query by example" sub="Take one stored session's vector and search the database for its nearest neighbours, optionally filtered by host and time. Exact cosine search over the sparse inverted index - no approximation.">
      <form onSubmit={go}>
        <div class="fp-row">
          <label class="fp-field" style={{ flex: "2 1 260px" }}>Session id
            <input class="fp-mono" list="fp-sid-list" value={form.sessionId} onInput={set("sessionId")} placeholder="10.10.1.15@20250101T101500Z" />
            <datalist id="fp-sid-list">{suggestions.map((s) => <option key={s} value={s} />)}</datalist>
          </label>
          <label class="fp-field">Search in<select value={form.collection} onChange={set("collection")}><option value="baseline">baseline</option><option value="live">last run</option></select></label>
          <label class="fp-field">k<input type="number" min="1" max="500" value={form.k} onInput={set("k")} style={{ width: "70px" }} /></label>
          <label class="fp-field">Host filter<select value={form.filter} onChange={set("filter")}><option value="none">any host</option><option value="only">only host</option><option value="exclude">other hosts</option></select></label>
          {form.filter !== "none" && <label class="fp-field">Host<input value={form.host} onInput={set("host")} placeholder="(session's host)" style={{ width: "130px" }} /></label>}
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
          <DataTable rows={res.hits} rowKey={(h) => h.meta.session_id} maxHeight={360} onRowClick={(h) => form.collection === "live" && openSession(h.meta.session_id)} columns={[
            { key: "score", label: "Similarity", num: true, render: (h) => <><span class="fp-scorebar" style={{ width: `${Math.max(2, h.score * 50)}px` }} />{fmtScore(h.score)}</> },
            { key: "session", label: "Session", sort: (h) => h.meta.session_id, render: (h) => <span class="fp-mono">{h.meta.session_id}</span> },
            { key: "start", label: "Start", sort: (h) => h.meta.start, render: (h) => fmtTime(h.meta.start) },
            { key: "text", label: "Fingerprint", sort: (h) => h.text || "", render: (h) => <span class="fp-small fp-muted" style={{ display: "block", maxWidth: "520px", maxHeight: "3em", overflow: "hidden" }}>{h.text}</span> },
          ]} />
        </div>
      )}
    </Card>
  );
}

function TuneCard() {
  const { status, runOp, engine, refresh, toast, theme } = useContext(Ctx);
  const t = status.tune;
  const [params, setParams] = useState({ outlierPct: t?.params?.outlierPct ?? 0.5, clusterPct: t?.params?.clusterPct ?? 99.5, margin: t?.params?.margin ?? 0.02 });
  const set = (k) => (e) => setParams((p) => ({ ...p, [k]: Number(e.target.value) }));
  const opts = useMemo(() => (t ? {
    loo: histogramOption({ hist: t.loo_hist, thresholds: { outlier: status.cfg.outlier_threshold }, logY: true, xName: "Leave-one-out NN similarity (baseline vs rest of baseline)" }),
    cross: histogramOption({ hist: t.cross_hist, thresholds: { cluster: status.cfg.cluster_threshold }, logY: true, xName: "Best similarity to another host's session", color: themeVars().s3 }),
  } : null), [t, status.cfg.outlier_threshold, status.cfg.cluster_threshold, theme]);
  return (
    <Card title="Threshold tuning" sub="Each baseline session is removed in turn and searched against the rest. OUTLIER threshold = a low percentile of those scores minus a margin; CLUSTER threshold = a high percentile of cross-host similarity plus 0.01.">
      <div class="fp-row">
        <label class="fp-field">Outlier percentile<input type="number" step="0.1" min="0" max="50" value={params.outlierPct} onInput={set("outlierPct")} /></label>
        <label class="fp-field">Cluster percentile<input type="number" step="0.1" min="50" max="100" value={params.clusterPct} onInput={set("clusterPct")} /></label>
        <label class="fp-field">Margin<input type="number" step="0.01" min="0" max="0.5" value={params.margin} onInput={set("margin")} /></label>
        <button class="fp-btn" type="button" style={{ alignSelf: "flex-end" }} disabled={status.baseline.sessions < 10} onClick={() => runOp("tune", params).catch(() => {})}>Run tuning</button>
        {t && <button class="fp-btn primary" type="button" style={{ alignSelf: "flex-end" }} onClick={async () => {
          await engine.call("setConfig", { cfg: { outlier_threshold: t.suggested_outlier_threshold, cluster_threshold: t.suggested_cluster_threshold } });
          await refresh(); toast("Suggested thresholds applied - re-score the last run to see the effect");
        }}>Apply suggestion</button>}
      </div>
      {t ? <>
        <p class="fp-small" style={{ margin: "10px 0 0" }}>
          Tuned {fmtWhen(t.at)} on {fmtNum(t.sampled)} of {fmtNum(t.baseline_sessions)} sessions. Suggested OUTLIER <b>{t.suggested_outlier_threshold}</b> (current {status.cfg.outlier_threshold}),
          CLUSTER <b>{t.suggested_cluster_threshold}</b> (current {status.cfg.cluster_threshold}).
        </p>
        <div class="fp-grid cols-2" style={{ marginTop: "8px" }}>
          <Chart height={240} option={opts.loo} label="Histogram of leave-one-out similarity" />
          <Chart height={240} option={opts.cross} label="Histogram of cross-host similarity" />
        </div>
      </> : <p class="fp-muted fp-small" style={{ marginTop: "10px" }}>Not tuned yet.</p>}
    </Card>
  );
}

export function VectorDbView() {
  const { engine, status, runOp, refresh, toast, run, theme } = useContext(Ctx);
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
      <Card title="Vector database" sub="A sparse vector store written for this app: CSR rows plus an inverted index, exact cosine search with host/time filters, persisted as chunked typed arrays in IndexedDB (per Splunk user, in this browser). Nothing leaves the browser."
            actions={<Seg value={coll} options={[["baseline", "Baseline"], ["live", "Last run"]]} onChange={setColl} />}>
        {st.data && s ? <>
          <div class="fp-tiles">
            <Tile label="Vectors" value={fmtNum(s.rows)} note={`${fmtNum(s.entities)} hosts${s.deleted ? ` · ${fmtNum(s.deleted)} deleted` : ""}`} />
            <Tile label="Dimensions" value={fmtNum(s.dim)} note={`${fmtNum(s.dims_used)} in use`} />
            <Tile label="Non-zeros / vector" value={fmtNum(s.avg_nnz, 1)} note={`min ${s.min_nnz} · max ${s.max_nnz} · density ${(100 * s.density).toFixed(2)}%`} />
            <Tile label="Vector bytes" value={fmtBytes(s.vector_bytes)} note={`dense would be ${fmtBytes(s.dense_equivalent_bytes)}`} />
            <Tile label="Longest posting list" value={fmtNum(s.longest_posting)} note="vectors sharing one dimension" />
            <Tile label="Browser storage" value={st.data.storage ? fmtBytes(st.data.storage.usage) : "–"} note={st.data.storage ? `of ${fmtBytes(st.data.storage.quota)} quota · ${st.data.persistent ? "IndexedDB" : "memory only"}` : st.data.backend} />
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

      <Card title="Maintenance" sub="Bundles (.fpvdb) carry the baseline vectors, fingerprints, host profiles and thresholds - share one with a colleague, or move a baseline between browsers.">
        <div class="fp-row">
          <button class="fp-btn" type="button" disabled={!status.baseline.sessions} onClick={async () => {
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
          <button class="fp-btn" type="button" disabled={!run} onClick={async () => { await runOp("clear", { what: "run" }); setRev((x) => x + 1); toast("Last run cleared"); }}>Clear last run</button>
          <button class="fp-btn danger" type="button" onClick={async () => {
            if (!confirm("Delete the baseline, profiles, last run and settings stored in this browser?")) return;
            await runOp("clear", { what: "all" }); setRev((x) => x + 1); await refresh(); toast("Local database cleared");
          }}>Clear everything</button>
        </div>
      </Card>
    </div>
  );
}
