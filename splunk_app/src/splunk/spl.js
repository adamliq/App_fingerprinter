// SPL that turns raw FortiGate traffic logs into fortiprint's edge-aggregate IR:
// one row per (session, destination, service). The browser then builds the
// SessionAgg objects (rows.js) and everything downstream is identical to the
// Python tool. Sessionisation parameters come from the engine config, so the
// SPL and the in-browser parser can never disagree about what a session is.
//
// Notes (all verified against Splunk Enterprise 10.6):
//  * _time is stored with microsecond precision, so nanosecond eventtime
//    values are rounded to 6 decimals before they replace _time.
//  * The session id is derived in the browser from s_start (UTC) - SPL
//    strftime would use the searching user's timezone.
//  * The Fortinet add-on rewrites `action` to CIM values (ip-conn -> allowed)
//    and keeps the FortiOS value in `vendor_action`; it can also shadow
//    sentbyte/rcvdbyte with per-interval deltas. The SPL therefore reads the
//    vendor action and the cumulative byte counters from _raw.
//  * Like parser.py, statistics logs (logid 20, every 2 min for long-lived
//    sessions) and logtraffic-start logs are dropped: only close logs are flows.

const q = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

export function cidrExpr(field, nets) {
  if (!nets || !nets.length) return "false()";
  return nets.map((n) => `cidrmatch(${q(n)},${field})`).join(" OR ");
}

export const DEFAULT_BASE_SEARCH = "`fortiprint_traffic`";

// a flow's time: FortiOS eventtime (s, ms, us or ns) when present, else _time
const T_EXPR = "round(case(isnum(eventtime) AND eventtime>1e17, eventtime/1e9, isnum(eventtime) AND eventtime>1e14, eventtime/1e6, "
  + "isnum(eventtime) AND eventtime>1e11, eventtime/1e3, isnum(eventtime), eventtime, true(), _time), 6)";

/**
 * The largest gap between a flow's time (eventtime) and Splunk's _time, over
 * the newest 50,000 events: slices are bounded on _time but sessions on
 * eventtime, so the slices are widened by this much (see buildEdgesSpl tRange).
 * One row: sk_lo, sk_hi (seconds, eventtime - _time), n.
 */
export function buildSkewSpl({ baseSearch = DEFAULT_BASE_SEARCH } = {}) {
  const base = baseSearch.trim().replace(/^search\s+/i, "");
  return `search ${base} | head 50000 | eval sk=${T_EXPR}-_time | stats min(sk) as sk_lo max(sk) as sk_hi count as n`;
}

const PROTO_NAME = `case(proto==1,"icmp",proto==6,"tcp",proto==17,"udp",proto==47,"gre",proto==50,"esp",proto==58,"icmp6",proto==132,"sctp",true(),tostring(proto))`;

/**
 * opts.starts = [a, b]: keep only sessions that start in [a, b) (epoch s). Used
 * for time-sliced loading: the slice's flows must then cover
 * [a - idle_gap, b + window) so session starts and windows are exact.
 * opts.tRange = [lo, hi]: keep only flows whose own time (eventtime) is in
 * [lo, hi) - the slice's job searches a wider _time range when the two clocks
 * disagree, and this cuts it back exactly.
 */
export function buildEdgesSpl(cfg, { baseSearch = DEFAULT_BASE_SEARCH, sources = null, starts = null, tRange = null } = {}) {
  const nets = cfg.internal_nets;
  const srcFilter = cfg.sources === "internal" ? ` AND (${cidrExpr("src", nets)})` : "";
  const onlySources = sources && sources.length
    ? ` AND (${sources.map((s) => `src==${q(s)}`).join(" OR ")})` : "";
  const W = Number(cfg.burst_window), IDLE = Number(cfg.idle_gap), MIN = Number(cfg.min_flows);
  const inWindow = cfg.window ? `if(t-s_start<=${Number(cfg.window)}, 1, 0)` : "1";
  const slice = starts ? ` AND s_start>=${Number(starts[0])} AND s_start<${Number(starts[1])}` : "";
  const tCut = tRange ? `| where t>=${Number(tRange[0])} AND t<${Number(tRange[1])}` : null;
  const base = baseSearch.trim().replace(/^search\s+/i, "");
  // Cost: every command below `sort` runs on the search head over every flow,
  // so per-flow work is kept to four evals (several assignments each) and the
  // service name is only built on the aggregated rows. Memory: the buffering
  // commands (sort, streamstats state, appendpipe) see only the nine fields
  // kept - _raw and the other internal fields are dropped first - and
  // eventstats only ever runs on edge rows. Session totals ride along as
  // sentinel edges: dst "~o" counts the flows after the window, "~b" carries the burst.
  return [
    `search ${base}`,
    `| eval src=coalesce(srcip, src_ip), dst=coalesce(dstip, dest_ip), fp_act=lower(coalesce(vendor_action, action))`,
    `| where isnotnull(src) AND isnotnull(dst) AND (isnull(type) OR type=="traffic") AND coalesce(tonumber(logid), 0)!=20 AND coalesce(fp_act, "")!="start"${srcFilter}${onlySources}`,
    // one pass over _raw for both cumulative byte counters (FortiOS writes sentbyte first)
    `| rex field=_raw "(?:^|[\\s,])sentbyte=\\"?(?<fp_sb>\\d+)(?:.*?[\\s,]rcvdbyte=\\"?(?<fp_rb>\\d+))?"`,
    `| eval t=${T_EXPR}, `
      + `dport=coalesce(dstport, dest_port, 0), proto=coalesce(proto, 6), blocked=if(in(fp_act,"deny","ip-conn","blocked","drop","reject"),1,0), `
      + `sent=coalesce(tonumber(fp_sb),sentbyte,0), rcvd=coalesce(tonumber(fp_rb),rcvdbyte,0), dst_int=if(${cidrExpr("dst", nets)}, dst, null())`,
    ...(tCut ? [tCut] : []),
    `| fields t src dst dport proto blocked sent rcvd dst_int | fields - _*`,
    `| sort 0 t`,
    // sessions: a new one starts after idle_gap seconds of silence from the source
    `| streamstats current=f last(t) as prev_t by src`,
    `| eval s0=if(isnull(prev_t) OR t-prev_t>${IDLE}, t, null())`,
    `| streamstats last(s0) as s_start by src`,
    // inter-arrival per edge within one session (state keyed by edge, not session)
    `| streamstats current=f last(t) as e_prev last(s_start) as e_s by src dst dport proto`,
    `| eval inw=${inWindow}, iv=if(inw==1 AND e_s==s_start, t-e_prev, null()), dst=if(inw==1, dst, "~o"), dport=if(inw==1, dport, 0), proto=if(inw==1, proto, 0)`,
    // Burst = most distinct internal peers within any burst_window seconds (as
    // max_distinct_in_window). streamstats time_window is not used: its window is
    // capped at max_stream_window (10k) events across ALL groups, so a busy
    // firewall would undercount. Each peer's flows merge into covered intervals
    // [first, last+W] instead, and the burst is their maximum overlap, found by
    // a cumulative sweep with no window limit.
    `| appendpipe [ where inw==1 AND isnotnull(dst_int)`
      + ` | streamstats current=f last(t) as b_prev last(s_start) as b_s by src dst_int`
      + ` | eval b_new=if(isnull(b_prev) OR b_s!=s_start OR t-b_prev>${W}, 1, 0)`
      + ` | streamstats sum(b_new) as b_iv by src dst_int`
      + ` | stats min(t) as b_lo max(t) as b_hi by src s_start dst_int b_iv`
      + ` | eval b_end=mvappend("0","1") | fields src s_start b_lo b_hi b_end | mvexpand b_end`
      + ` | eval b_end=tonumber(b_end), b_t=if(b_end==1, b_hi+${W}, b_lo), b_d=if(b_end==1, -1, 1)`
      + ` | sort 0 src s_start b_t b_end`
      + ` | streamstats sum(b_d) as b_open by src s_start`
      + ` | stats max(b_open) as burst by src s_start | eval dst="~b", dport=0, proto=0, inw=1 ]`,
    `| stats count as flows sum(blocked) as blocked sum(sent) as sent sum(rcvd) as rcvd min(t) as first max(t) as last avg(iv) as iv_mean stdevp(iv) as iv_sd max(burst) as burst by src s_start dst dport proto`,
    `| eval fp_edge=if(dst=="~o" OR dst=="~b", 0, 1), in_n=if(fp_edge==1, flows, 0), out_n=if(dst=="~o", flows, 0), in_last=if(fp_edge==1, last, null())`,
    `| eventstats sum(in_n) as s_flows sum(out_n) as truncated max(in_last) as s_end max(burst) as burst by src s_start`,
    `| where fp_edge==1 AND s_flows>=${MIN}${slice}`,
    `| eval pname=${PROTO_NAME}, service=if(proto==1 OR proto==58, pname, dport."/".pname), `
      + `burst=coalesce(burst, 0), iv_mean=coalesce(iv_mean, 0), iv_cv=if(iv_mean>0, iv_sd/iv_mean, null())`,
    `| table src s_start s_end s_flows truncated burst dst service flows blocked sent rcvd first last iv_mean iv_cv`,
  ].join("\n");
}

/** SPL to pull the raw events behind one session (for drill-down into Splunk search). */
export function buildRawEventsSpl(cfg, src, { baseSearch = DEFAULT_BASE_SEARCH } = {}) {
  const base = baseSearch.trim().replace(/^search\s+/i, "");
  return `search ${base} (srcip=${q(src)} OR src_ip=${q(src)})\n| table _time srcip dstip dstport proto service action sentbyte rcvdbyte policyid app`;
}
