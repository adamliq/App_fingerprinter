import { useContext, useEffect, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Seg, IntelBadge, BLOCKED_HELP } from "../components.jsx";
import { fmtNum, fmtTime, fmtBytes } from "../format.js";
import { destinationsLimits, notListedText, reasonText } from "../triage.js";

const LIMIT = 500;
const KINDS = [["dst", "Destinations"], ["dst_service", "Destination services"], ["pair", "Source → destination pairs"]];
const SCOPES = [["all", "All sessions"], ["anomalies", "Anomalies"]];
const ROW_KEY = { dst: (r) => r.dst, dst_service: (r) => `${r.dst}|${r.service}`, pair: (r) => `${r.src}|${r.dst}` };

const scopeCell = { key: "internal", label: "Scope", sort: (r) => (r.internal ? 1 : 0), render: (r) => (r.internal ? "internal" : "external") };
const share = (x) => (x === null || x === undefined ? "–" : `${fmtNum(100 * x, 1)}%`);

/**
 * The Intel column (spec 2.8; kinds dst and pair, of the destination): its listing's badge, "not listed" (whole load or
 * analysed sessions), or "–" and the reason; none while every intel source is off.
 */
function intelColumn(intel) {
  if (!intel || intel.reason === "off") return [];
  return [{ key: "intel", label: "Intel", sort: (r) => ({ listed: 3, listed_blocked: 2, grey: 1, not_listed: 0 }[r.intel?.state] ?? -1),
    render: (r) => {
      const x = r.intel;
      if (!intel.on || !x) return <span class="fp-muted" title={reasonText(intel.reason || "before_050")}>–</span>;
      if (x.state === "not_listed") return <span class="fp-muted">{notListedText(intel.coverage)}</span>;
      return <IntelBadge state={x.state} label={x.label} refKey={x.key} notes={x.notes} common={x.common} />;
    } }];
}

function columnsOf(kind, intel = null) {
  const counts = [
    { key: "sources", label: "Sources", num: true, render: (r) => fmtNum(r.sources) },
    { key: "flagged_sources", label: "Flagged sources", num: true, render: (r) => fmtNum(r.flagged_sources) },
    { key: "sessions", label: "Sessions", num: true, render: (r) => fmtNum(r.sessions) },
    { key: "flows", label: "Flows", num: true, render: (r) => fmtNum(r.flows) },
    { key: "blocked", label: "Blocked", num: true, title: BLOCKED_HELP, render: (r) => fmtNum(r.blocked) },
    { key: "blocked_share", label: "Blocked share", num: true, title: BLOCKED_HELP, render: (r) => share(r.blocked_share) },
  ];
  const dst = { key: "dst", label: "Destination", render: (r) => <span class="fp-mono">{r.dst}</span> };
  if (kind === "dst") {
    return [dst, ...intelColumn(intel), scopeCell, ...counts,
      { key: "services", label: "Services", num: true, render: (r) => fmtNum(r.services) },
      { key: "top_services", label: "Top services", sort: (r) => r.top_services.join(","), render: (r) => <span class="fp-mono fp-small">{r.top_services.join(", ")}</span> },
      { key: "sent", label: "Sent", num: true, render: (r) => fmtBytes(r.sent) },
      { key: "rcvd", label: "Rcvd", num: true, render: (r) => fmtBytes(r.rcvd) }];
  }
  if (kind === "dst_service") return [dst, { key: "service", label: "Service", render: (r) => <span class="fp-mono">{r.service}</span> }, scopeCell, ...counts];
  return [
    { key: "src", label: "Source IP", render: (r) => <span class="fp-mono">{r.src}</span> }, dst, ...intelColumn(intel), scopeCell,
    { key: "sessions", label: "Sessions", num: true, render: (r) => fmtNum(r.sessions) },
    { key: "flows", label: "Flows", num: true, render: (r) => fmtNum(r.flows) },
    { key: "blocked", label: "Blocked", num: true, title: BLOCKED_HELP, render: (r) => fmtNum(r.blocked) },
    { key: "services", label: "Services", num: true, render: (r) => (
      <span title={r.service_list.join(", ") + (r.services > r.service_list.length ? ", …" : "")}>{fmtNum(r.services)}</span>) },
    { key: "sent", label: "Sent", num: true, render: (r) => fmtBytes(r.sent) },
    { key: "rcvd", label: "Rcvd", num: true, render: (r) => fmtBytes(r.rcvd) },
    { key: "first", label: "First (UTC)", render: (r) => fmtTime(r.first) },
    { key: "last", label: "Last (UTC)", render: (r) => fmtTime(r.last) },
    { key: "flagged", label: "Flagged", sort: (r) => (r.flagged ? 1 : 0), render: (r) => (r.flagged ? <span class="fp-tag">anomaly</span> : <span class="fp-muted">–</span>) },
  ];
}

/** Destinations of the last run (P2.5): per destination, per destination and service, and per source → destination pair. */
export function DestinationsView() {
  const { engine, run, status, toast, openSession, setTab, focus, setFocus } = useContext(Ctx);
  const [kind, setKind] = useState("dst");
  const [scope, setScope] = useState("all");
  const [q, setQ] = useState("");
  const [data, setData] = useState(null);

  // a filter from another view (showDestinations: Threat IPs' "Its destinations", src:{ip}, and its "Pairs in
  // Destinations", dst:{address} or src:{address}), read once: the source -> destination pairs it names, of all sessions
  useEffect(() => {
    const f = focus?.destFilter;
    if (f === null || f === undefined) return;
    if (typeof f === "string") { setKind("pair"); setScope("all"); setQ(f); }
    setFocus((x) => ({ ...x, destFilter: null }));
  }, [focus?.destFilter]);

  useEffect(() => {
    if (!run) { setData(null); return; }
    let alive = true;
    // a short pause while typing in the filter; the engine keeps the sorted rows, so each call only filters them
    const t = setTimeout(() => {
      engine.call("destinations", { kind, scope, limit: LIMIT, q })
        .then((d) => alive && setData(d), (e) => { if (alive) { setData(null); toast(e.message, "error"); } });
    }, q ? 150 : 0);
    return () => { alive = false; clearTimeout(t); };
  }, [run?.at, kind, scope, q]);

  if (!run) return <Empty title="No detection run yet">Analyse recent traffic on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;

  const shown = data && data.kind === kind && data.scope === scope ? data : null;
  const onRow = kind === "pair" ? (r) => r.first_session && openSession(r.first_session)
    : (r) => { setKind("pair"); setQ(`dst:${r.dst}`); }; // the pairs TO this destination, not those from it
  const total = shown?.total ?? 0;
  return (
    <Card title={`Destinations (${fmtNum(total)})`} sub={destinationsLimits(run, status.cfg)}>
      <div class="fp-row" style={{ marginBottom: "10px" }}>
        <Seg value={kind} options={KINDS} onChange={setKind} />
        <Seg value={scope} options={SCOPES} onChange={setScope} />
        <input class="fp-input" type="search" placeholder="Filter: an address (exact), dst: or src:address, listed, or part of an address or service" value={q}
               onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 200px" }} aria-label="Filter" />
      </div>
      {!shown ? <div class="fp-muted">Loading…</div> : <>
        <DataTable rows={shown.rows} columns={columnsOf(kind, shown.intel)} rowKey={ROW_KEY[kind]} maxHeight={640} onRowClick={onRow} />
        <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
          {total > LIMIT && <>showing the first {fmtNum(LIMIT)} by {kind === "pair" ? "flows" : "sources"}. </>}
          {kind === "pair" ? "Click a pair to open its first session." : "Click a destination to see its source → destination pairs."}
        </p>
      </>}
    </Card>
  );
}
