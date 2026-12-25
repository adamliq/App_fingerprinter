// Python-compatible number formatting, so fingerprint text matches the Python tool.
// f"{x:.Nf}" rounds the exact binary value half-to-even; JS toFixed rounds ties up.

// Is x exactly halfway between two d-decimal numbers? Decided on x's exact decimal expansion
// (toFixed is exact up to 100 digits, and a binary tie has at most d + 1 fractional digits).
function exactTie(x, d) {
  const frac = Math.abs(x).toFixed(100).split(".")[1] || "";
  return frac[d] === "5" && !/[1-9]/.test(frac.slice(d + 1));
}

export function pyFixed(x, d = 0) {
  if (!Number.isFinite(x)) return String(x);
  const s = x.toFixed(d);
  const scale = 10 ** d;
  const scaled = x * scale;
  // exact tie (e.g. 2.5 -> "2", 0.125 -> "0.12"): only possible if x*2*10^d is an integer. The product
  // can round onto a tie when x is not one (0.3225 * 1000 === 322.5, but 0.3225 is stored above it), so
  // a tie is confirmed on the exact value
  if (Number.isInteger(scaled * 2) && !Number.isInteger(scaled) && Math.abs(x) < 1e21 && exactTie(x, d)) {
    const down = Math.floor(scaled);
    const pick = down % 2 === 0 ? down : down + 1;
    return (pick / scale).toFixed(d);
  }
  return s;
}

export function pyRound(x, d = 0) {
  return Number(pyFixed(x, d));
}

export function fmtBytes(n) {
  for (const unit of ["B", "KB", "MB", "GB", "TB"]) {
    if (n < 1024) return `${pyFixed(n, 0)}${unit}`;
    n /= 1024;
  }
  return `${pyFixed(n, 0)}PB`;
}

export function shortList(items, n = 5) {
  const s = items.slice(0, n).join(", ");
  return s + (items.length > n ? ` (+${items.length - n} more)` : "");
}

export function utcMinute(epochSeconds) {
  const iso = new Date(Math.floor(epochSeconds) * 1000).toISOString(); // 2026-12-10T08:41:00.000Z
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

export function compactUtc(epochSeconds) {
  const iso = new Date(Math.floor(epochSeconds) * 1000).toISOString();
  return iso.slice(0, 19).replace(/[-:]/g, "") + "Z"; // 20261210T084100Z
}
