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

export function buildEdgesSpl(cfg, { baseSearch = DEFAULT_BASE_SEARCH, sources = null } = {}) {
  const nets = cfg.internal_nets;
  const srcFilter = cfg.sources === "internal" ? ` AND (${cidrExpr("src", nets)})` : "";
  const onlySources = sources && sources.length
    ? ` AND (${sources.map((s) => `src==${q(s)}`).join(" OR ")})` : "";
  const W = Number(cfg.burst_window);
  const windowFilter = cfg.window ? `\n| where _time - s_start <= ${Number(cfg.window)}` : "";
  const base = baseSearch.trim().replace(/^search\s+/i, "");
  return [
    `search ${base}`,
    `| eval fp_t=round(case(isnum(eventtime) AND eventtime>1e17, eventtime/1e9, isnum(eventtime) AND eventtime>1e14, eventtime/1e6, isnum(eventtime) AND eventtime>1e11, eventtime/1e3, isnum(eventtime), eventtime, true(), _time), 6)`,
    `| eval src=coalesce(srcip, src_ip), dst=coalesce(dstip, dest_ip), dport=coalesce(dstport, dest_port), proto=coalesce(proto, 6)`,
    `| eval fp_act=lower(coalesce(vendor_action, action))`,
    `| where isnotnull(src) AND isnotnull(dst) AND coalesce(tonumber(logid), 0)!=20 AND coalesce(fp_act, "")!="start"${srcFilter}${onlySources}`,
    `| rex field=_raw "(?:^|[\\s,])sentbyte=\\"?(?<fp_sb>\\d+)" | rex field=_raw "(?:^|[\\s,])rcvdbyte=\\"?(?<fp_rb>\\d+)"`,
    `| eval pname=case(proto==1,"icmp",proto==6,"tcp",proto==17,"udp",proto==47,"gre",proto==50,"esp",proto==58,"icmp6",proto==132,"sctp",true(),tostring(proto))`,
    `| eval service=if(proto==1 OR proto==58, pname, dport."/".pname)`,
    `| eval blocked=if(in(fp_act,"deny","ip-conn","blocked","drop","reject"),1,0), sent=coalesce(tonumber(fp_sb),sentbyte,0), rcvd=coalesce(tonumber(fp_rb),rcvdbyte,0)`,
    `| eval dst_int=if(${cidrExpr("dst", nets)}, dst, null())`,
    `| eval _time=fp_t`,
    `| fields _time src dst service blocked sent rcvd dst_int`,
    `| sort 0 _time`,
    `| streamstats current=f last(_time) as prev_t by src`,
    `| eval new_sess=if(isnull(prev_t) OR _time-prev_t>${Number(cfg.idle_gap)}, 1, 0)`,
    `| streamstats sum(new_sess) as sn by src`,
    `| eventstats min(_time) as s_start count as s_total by src sn${windowFilter}`,
    `| eventstats count as s_flows max(_time) as s_end by src sn`,
    `| where s_flows >= ${Number(cfg.min_flows)}`,
    `| sort 0 _time`,
    // Burst = most distinct internal peers within any burst_window seconds (as
    // max_distinct_in_window). streamstats time_window is not used: its window is
    // capped at max_stream_window (10k) events across ALL groups, so a busy
    // firewall would undercount. Instead each peer's flows merge into covered
    // intervals [first, last+W], and the burst is the maximum overlap, found by
    // a cumulative sweep with no window limit.
    `| appendpipe [ where isnotnull(dst_int)`
      + ` | streamstats current=f last(_time) as fp_dprev by src sn dst_int`
      + ` | eval fp_new=if(isnull(fp_dprev) OR _time-fp_dprev>${W}, 1, 0)`
      + ` | streamstats sum(fp_new) as fp_iv by src sn dst_int`
      + ` | stats min(_time) as fp_s max(_time) as fp_e by src sn dst_int fp_iv`
      + ` | eval fp_end=mvappend("0","1") | fields src sn fp_s fp_e fp_end | mvexpand fp_end`
      + ` | eval fp_end=tonumber(fp_end), fp_t=if(fp_end==1, fp_e+${W}, fp_s), fp_d=if(fp_end==1, -1, 1)`
      + ` | sort 0 src sn fp_t fp_end`
      + ` | streamstats sum(fp_d) as fp_open by src sn`
      + ` | stats max(fp_open) as burst by src sn | eval fp_aux=1 ]`,
    `| eventstats max(burst) as burst by src sn`,
    `| where isnull(fp_aux)`,
    `| eval burst=coalesce(burst, 0)`,
    `| streamstats current=f last(_time) as e_prev by src sn dst service`,
    `| eval iv=_time-e_prev`,
    `| stats count as flows sum(blocked) as blocked sum(sent) as sent sum(rcvd) as rcvd min(_time) as first max(_time) as last avg(iv) as iv_mean stdevp(iv) as iv_sd by src sn s_start s_end s_flows s_total burst dst service`,
    `| eval truncated=s_total-s_flows, iv_mean=coalesce(iv_mean,0), iv_cv=if(iv_mean>0, iv_sd/iv_mean, null())`,
    `| table src s_start s_end s_flows truncated burst dst service flows blocked sent rcvd first last iv_mean iv_cv`,
  ].join("\n");
}

/** SPL to pull the raw events behind one session (for drill-down into Splunk search). */
export function buildRawEventsSpl(cfg, src, { baseSearch = DEFAULT_BASE_SEARCH } = {}) {
  const base = baseSearch.trim().replace(/^search\s+/i, "");
  return `search ${base} (srcip=${q(src)} OR src_ip=${q(src)})\n| table _time srcip dstip dstport proto service action sentbyte rcvdbyte policyid app`;
}
