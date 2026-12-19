// Minimal Splunk REST search client for code running inside Splunk Web
// (page or Web Worker). Requests go through Splunk Web's splunkd proxy
// (/<locale>/splunkd/__raw/...) using the browser's session cookie plus the
// X-Splunk-Form-Key CSRF header - the same contract @splunk/splunk-utils uses.
// No server-side component is involved.

export function csrfFromCookie(cookie, port) {
  const re = port ? new RegExp(`(?:^|; )splunkweb_csrf_token_${port}=([^;]*)`) : /(?:^|; )splunkweb_csrf_token_\d+=([^;]*)/;
  const m = String(cookie || "").match(re);
  return m ? decodeURIComponent(m[1]) : null;
}

export class SplunkError extends Error {
  constructor(message, { status, messages, finalized = false, job = null } = {}) {
    super(message);
    this.name = "SplunkError";
    this.status = status;
    this.messages = messages || [];
    this.finalized = finalized; // the job was stopped early (disk quota, time limit, a user)
    this.job = job; // its last status, when there is one
  }
}

const sleep = (ms, signal) => new Promise((resolve, reject) => {
  const t = setTimeout(resolve, ms);
  signal?.addEventListener("abort", () => { clearTimeout(t); reject(new DOMException("aborted", "AbortError")); }, { once: true });
});

function messagesOf(json) {
  const m = json?.messages || json?.entry?.[0]?.content?.messages || [];
  return m.map((x) => `${x.type}: ${x.text}`);
}

export class SplunkClient {
  constructor({ splunkdPath = "/en-US/splunkd/__raw", csrf = null, app = "fortiprint", user = "-",
                fetchImpl = (...a) => fetch(...a), pageSize = 50000 } = {}) {
    this.base = splunkdPath.replace(/\/$/, "");
    this.csrf = csrf;
    this.app = app;
    this.user = user;
    this.fetch = fetchImpl;
    this.pageSize = pageSize;
  }

  ns(path) {
    return `${this.base}/servicesNS/${encodeURIComponent(this.user)}/${encodeURIComponent(this.app)}/${path}`;
  }

  async request(url, { method = "GET", params = null, form = null, signal } = {}) {
    const qs = params ? `?${new URLSearchParams(params)}` : "";
    const headers = { "X-Requested-With": "XMLHttpRequest", Accept: "application/json" };
    if (this.csrf) headers["X-Splunk-Form-Key"] = this.csrf;
    let body;
    if (form) {
      headers["Content-Type"] = "application/x-www-form-urlencoded";
      body = new URLSearchParams(form).toString();
    }
    const res = await this.fetch(url + qs, { method, headers, body, credentials: "same-origin", signal });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON error page */ }
    if (!res.ok) {
      const msgs = messagesOf(json);
      const hint = res.status === 401 || res.status === 403 ? " (your Splunk session may have expired - log in again and reload this page)" : "";
      throw new SplunkError(`Splunk REST ${method} ${url} failed: HTTP ${res.status}${msgs.length ? ` - ${msgs.join("; ")}` : ""}${hint}`,
        { status: res.status, messages: msgs });
    }
    return json;
  }

  async createJob(search, { earliest = "-24h", latest = "now", ttl = 900, autoCancel = 120, signal } = {}) {
    // auto_cancel: splunkd cancels the job by itself once nobody has polled it for
    // that long (tab closed, worker gone, or the POST was aborted in flight).
    const form = { search, output_mode: "json", ttl: String(ttl), exec_mode: "normal", auto_cancel: String(autoCancel) };
    if (earliest !== null && earliest !== undefined && earliest !== "") form.earliest_time = String(earliest);
    if (latest !== null && latest !== undefined && latest !== "") form.latest_time = String(latest);
    const json = await this.request(this.ns("search/jobs"), { method: "POST", form, signal });
    if (!json?.sid) throw new SplunkError("Splunk did not return a search id", { messages: messagesOf(json) });
    return json.sid;
  }

  async jobStatus(sid, { signal, retries = 3 } = {}) {
    for (let attempt = 0; ; attempt++) {
      try {
        const json = await this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}`), { params: { output_mode: "json" }, signal });
        return json?.entry?.[0]?.content || {};
      } catch (e) {
        // ride out a restarting search head or a flaky proxy, nothing else
        const transient = e?.name !== "AbortError" && (e instanceof TypeError || (e?.status >= 500 && e?.status < 600));
        if (!transient || attempt >= retries) throw e;
        await sleep(1000 * 2 ** attempt, signal);
      }
    }
  }

  /** Problems that make a DONE job's results incomplete, as user-facing strings. */
  static jobWarnings(c) {
    const out = [];
    if (c.isFinalized) out.push("The search was finalized (stopped early) - results cover only part of the time range.");
    for (const m of c.messages || []) {
      const type = String(m.type || "").toUpperCase();
      if (type === "ERROR" || type === "FATAL" || type === "WARN") out.push(`${type}: ${m.text}`);
    }
    return out;
  }

  /**
   * Poll until the job is done. With stopIfFinalized a job that splunkd
   * finalized (it does that when the role's search disk quota fills up) is
   * reported as a SplunkError with finalized = true as soon as it is seen,
   * before any result is read, so the caller can retry with a smaller range.
   */
  async waitForJob(sid, { onProgress, signal, interval = 750, stopIfFinalized = false } = {}) {
    for (;;) {
      const c = await this.jobStatus(sid, { signal });
      onProgress?.({ sid, state: c.dispatchState, progress: Number(c.doneProgress || 0), disk: Number(c.diskUsage || 0),
                     events: Number(c.eventCount || 0), scanned: Number(c.scanCount || 0), results: Number(c.resultCount || 0) });
      if (c.isFailed || c.dispatchState === "FAILED") {
        const msgs = (c.messages || []).map((m) => `${m.type}: ${m.text}`);
        throw new SplunkError(`search failed${msgs.length ? `: ${msgs.join("; ")}` : ""}`, { messages: msgs });
      }
      if (stopIfFinalized && (c.isFinalized === true || c.isFinalized === "1" || c.dispatchState === "FINALIZING")) {
        const msgs = (c.messages || []).map((m) => `${m.type}: ${m.text}`);
        throw new SplunkError(`search was finalized before it finished${msgs.length ? `: ${msgs.join("; ")}` : ""}`,
          { messages: msgs, finalized: true, job: c });
      }
      if (c.isDone || c.dispatchState === "DONE") return c;
      await sleep(interval, signal);
    }
  }

  /**
   * Async iterator over result pages ({fields, columns}) of a finished job.
   * With a known total it keeps paging until every row is fetched: splunkd may
   * return fewer rows per request than asked ([restapi] maxresultrows).
   */
  async *resultPages(sid, { total = null, signal } = {}) {
    let offset = 0;
    for (;;) {
      const page = await this.request(this.ns(`search/v2/jobs/${encodeURIComponent(sid)}/results`), {
        params: { output_mode: "json_cols", count: String(this.pageSize), offset: String(offset) }, signal });
      const cols = page?.columns || [];
      const n = cols.length ? cols[0].length : 0;
      if (n) yield { ...page, offset };
      offset += n;
      if (!n) return;
      if (total !== null ? offset >= total : n < this.pageSize) return;
    }
  }

  /** Stop a running job or discard a finished one (best effort). */
  async cancel(sid) {
    try {
      await this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}/control`), { method: "POST", form: { action: "cancel", output_mode: "json" } });
    } catch { /* best effort */ }
  }

  /**
   * The search disk quota (MB) of the logged-in user: the largest
   * srchDiskQuota of their roles and the roles those import. null when it
   * cannot be read (no permission, older Splunk) - callers then rely on
   * finalized-job retries alone.
   */
  async diskQuotaMB({ signal } = {}) {
    try {
      const me = await this.request(this.ns("authentication/current-context"), { params: { output_mode: "json" }, signal });
      const todo = [...(me?.entry?.[0]?.content?.roles || [])], seen = new Set();
      let best = null;
      while (todo.length && seen.size < 50) {
        const r = todo.shift();
        if (seen.has(r)) continue;
        seen.add(r);
        const j = await this.request(this.ns(`authorization/roles/${encodeURIComponent(r)}`), { params: { output_mode: "json" }, signal });
        const c = j?.entry?.[0]?.content || {};
        const q = Number(c.srchDiskQuota);
        if (Number.isFinite(q) && q > 0) best = Math.max(best ?? 0, q);
        todo.push(...(c.imported_roles || []));
      }
      return best;
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      return null;
    }
  }

  /**
   * Whether a search is a single `search` command once Splunk expands its macros
   * (search/parser with parse_only: it starts no job). Throws when Splunk
   * cannot parse it.
   */
  async isOneSearch(search, { signal } = {}) {
    const json = await this.request(this.ns("search/parser"), { method: "POST", form: { q: search, parse_only: "true", output_mode: "json" }, signal });
    if (!Array.isArray(json?.commands)) throw new SplunkError("Splunk's search parser returned no commands");
    return json.commands.length === 1 && json.commands[0]?.command === "search";
  }

  /** Resolve Splunk time modifiers ("-7d@d", "now", epoch) to epoch seconds, in the user's time zone. */
  async parseTimes(times, { signal } = {}) {
    const params = new URLSearchParams([...times.map((t) => ["time", String(t)]), ["output_mode", "json"], ["output_time_format", "%s.%Q"]]);
    const json = await this.request(this.ns("search/timeparser"), { params, signal });
    return times.map((t) => {
      const v = Number(json?.[String(t)]);
      if (!Number.isFinite(v)) throw new SplunkError(`Splunk could not parse the time "${t}"`);
      return v;
    });
  }

  /**
   * Run a search to completion and stream its result pages to onPage.
   * Returns {sid, results, status, warnings}; warnings list anything that makes
   * the results incomplete (finalized job, peer errors). The job is cancelled
   * on any failure and discarded once its results are read. With
   * stopIfFinalized a finalized job throws (see waitForJob) instead.
   */
  async run(search, { earliest, latest, onProgress, onPage, signal, stopIfFinalized = false } = {}) {
    const sid = await this.createJob(search, { earliest, latest, signal });
    try {
      const st = await this.waitForJob(sid, { onProgress, signal, stopIfFinalized });
      const total = Number(st.resultCount || 0);
      let got = 0;
      for await (const page of this.resultPages(sid, { total, signal })) {
        got += page.columns[0].length;
        onPage?.(page);
        onProgress?.({ sid, state: "FETCHING", progress: 1, results: total, fetched: got });
      }
      if (got !== total) throw new SplunkError(`fetched ${got} of ${total} result rows from job ${sid}`);
      return { sid, results: got, status: st, warnings: SplunkClient.jobWarnings(st) };
    } finally {
      // results are in memory now: free the job's disk quota before the next job (a retry
      // after a finalized slice would otherwise race the old job's artifact for the quota)
      await this.cancel(sid);
    }
  }
}
