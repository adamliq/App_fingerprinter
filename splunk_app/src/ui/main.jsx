// Page entry. Built as a classic IIFE script to appserver/static/pages/fortiprint.js.
//
// Splunk Web 10.4+ serves the "fortiprint" view through the built-in
// pages/splunk_ui_app.html template, which loads /config ($C) and then this
// file (window.PAGE_PATH) into an otherwise empty <body>: we mount ourselves.
// The classic Simple XML fallback dashboard sets window.FORTIPRINT_MANUAL and
// calls window.FortiPrint.mount(element) instead.
import { render } from "preact";
import css from "./style.css";
import { App } from "./app.jsx";
import { splunkEnv } from "./env.js";
import { EngineClient } from "../app/engine.js";

const SCRIPT_SRC = (typeof document !== "undefined" && document.currentScript && document.currentScript.src) || null;

function injectCss() {
  if (document.getElementById("fortiprint-style")) return;
  const s = document.createElement("style");
  s.id = "fortiprint-style";
  s.textContent = css;
  document.head.appendChild(s);
}

function fatal(root, title, err) {
  root.innerHTML = "";
  const box = document.createElement("div");
  box.className = "fp-empty";
  const h = document.createElement("h2");
  h.textContent = title;
  const p = document.createElement("pre");
  p.className = "fp-pre";
  p.style.textAlign = "left";
  p.textContent = String(err && (err.stack || err.message) || err);
  box.append(h, p);
  root.append(box);
}

export async function mount(target, opts = {}) {
  injectCss();
  const root = typeof target === "string" ? document.querySelector(target) : target;
  if (!root) throw new Error("FortiPrint.mount: target element not found");
  root.classList.add("fp-root");
  root.innerHTML = '<div class="fp-empty">Starting FortiPrint…</div>';
  const env = splunkEnv(opts.scriptSrc || SCRIPT_SRC);
  const engine = new EngineClient(opts.staticBase || env.staticBase);
  try {
    await engine.start({ forceMainThread: !!opts.forceMainThread || /[?&]fp_main_thread=1\b/.test(location.search) });
    await engine.call("init", {
      dbName: `fortiprint:${env.user}`,
      splunk: env.inSplunk ? { splunkdPath: env.splunkdPath, csrf: env.csrf, user: env.user, app: env.app } : null,
    });
  } catch (e) {
    fatal(root, "FortiPrint could not start its engine", e);
    return null;
  }
  root.innerHTML = "";
  render(<App engine={engine} env={env} />, root);
  return { engine, env };
}

if (typeof window !== "undefined") {
  window.FortiPrint = { mount, version: __FP_VERSION__ };
  if (!window.FORTIPRINT_MANUAL) {
    const boot = () => {
      let el = document.getElementById("fortiprint-root");
      if (!el) {
        el = document.createElement("div");
        el.id = "fortiprint-root";
        document.body.appendChild(el);
      }
      document.body.style.margin = "0";
      mount(el);
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
    else boot();
  }
}
