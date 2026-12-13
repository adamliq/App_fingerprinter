// Where are we running? Inside Splunk Web (page template or classic dashboard)
// the /config script defines window.$C with the locale, user and splunkd proxy.
import { csrfFromCookie } from "../splunk/rest.js";

export function splunkEnv(scriptSrc) {
  const C = (typeof window !== "undefined" && window.$C) || null;
  const seg = location.pathname.split("/").filter(Boolean);
  const locale = C?.LOCALE || (/^[a-z]{2}-[A-Z]{2}$/.test(seg[0] || "") ? seg[0] : "en-US");
  const root = C?.MRSPARKLE_ROOT_PATH || "";
  const splunkdPath = C?.SPLUNKD_PATH || `${root}/${locale}/splunkd/__raw`;
  const port = C?.MRSPARKLE_PORT_NUMBER || location.port || "";
  const user = C?.USERNAME || "anonymous";
  const app = C?.APP || "fortiprint";
  const staticBase = scriptSrc ? scriptSrc.replace(/[^/]*$/, "") : `${root}/${locale}/static/app/fortiprint/pages/`;
  return {
    inSplunk: !!C, locale, root, port, user, app, staticBase,
    splunkdPath: new URL(splunkdPath, location.href).href.replace(/\/$/, ""),
    csrf: csrfFromCookie(typeof document !== "undefined" ? document.cookie : "", port),
    version: C?.VERSION_LABEL || null,
    searchUrl: (spl, earliest, latest) => {
      const q = new URLSearchParams({ q: spl });
      if (earliest !== undefined) q.set("earliest", String(earliest));
      if (latest !== undefined) q.set("latest", String(latest));
      return `${root}/${locale}/app/${app}/search?${q}`;
    },
  };
}
