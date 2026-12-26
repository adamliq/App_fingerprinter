// numbers only, so "NaN" never shows (an imported bundle's documents can hold a text or an object where a number belongs)
export const fmtNum = (n, d = 0) => (typeof n !== "number" || Number.isNaN(n) ? "–" : n.toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d }));
export const fmtScore = (s) => (typeof s !== "number" || !Number.isFinite(s) ? "–" : s.toFixed(3));
// both return "–" for anything that is not a usable time (an imported bundle can hold anything)
const validDate = (ms) => { const d = typeof ms === "number" && ms ? new Date(ms) : null; return d && Number.isFinite(d.getTime()) ? d : null; };
export const fmtTime = (t) => { const d = validDate(t * 1000); return d ? d.toISOString().replace("T", " ").slice(0, 19) + "Z" : "–"; };
export const fmtWhen = (ms) => { const d = validDate(ms); return d ? d.toLocaleString() : "–"; };
export function fmtBytes(b) {
  if (typeof b !== "number" || !Number.isFinite(b)) return "–"; // also what an imported bundle's documents may hold instead of a number
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(b >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
export const fmtDur = (s) => (typeof s !== "number" || !Number.isFinite(s) ? "–" : s < 120 ? `${Math.round(s)}s` : s < 7200 ? `${Math.round(s / 60)}m` : `${(s / 3600).toFixed(1)}h`);
export function download(name, data, mime = "application/octet-stream") {
  const blob = data instanceof Blob ? data : new Blob([data], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* insecure context */ }
  const ta = document.createElement("textarea");
  ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  ta.remove();
  return ok;
}
