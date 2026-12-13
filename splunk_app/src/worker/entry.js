// Web Worker entry (module worker): a tiny RPC shell around EngineHost.
// Built to appserver/static/pages/engine.worker.mjs; the host lives in
// engine.host.mjs so the page can import it directly as a fallback.
// (Splunk Web serves .mjs files untouched; .js files get an i18n preamble
// that would break a worker.)
import { EngineHost } from "fortiprint-host";

const host = new EngineHost((ev) => self.postMessage({ type: "event", ev }));

self.onmessage = async ({ data }) => {
  const { id, method, args } = data || {};
  if (method === "cancel") { host.cancel(); return; }
  try {
    const result = await host.call(method, args);
    const transfer = [];
    if (result?.data instanceof ArrayBuffer) transfer.push(result.data);
    self.postMessage({ id, ok: true, result }, transfer);
  } catch (e) {
    self.postMessage({ id, ok: false, error: { name: e?.name || "Error", message: e?.message || String(e) } });
  }
};

self.postMessage({ type: "ready" });
