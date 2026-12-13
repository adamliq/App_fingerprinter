// SPL that turns raw FortiGate traffic logs into fortiprint's edge-aggregate IR:
// one row per (session, destination, service). The browser then builds the
// SessionAgg objects (rows.js) and everything downstream is identical to the
// Python tool. Sessionisation parameters come from the engine config, so the
// SPL and the in-browser parser can never disagree about what a session is.
//
// Notes (all verified against Splunk Enterprise 10.6):
//  * _time is stored with microsecond precision; nanosecond eventtime values
//    must be rounded to 6 decimals or `streamstats time_window` rejects the
//    input as unsorted.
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
    `| streamstats time_window=${Number(cfg.burst_window)}s dc(dst_int) as w by src sn`,
    `| eventstats max(w) as burst by src sn`,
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
