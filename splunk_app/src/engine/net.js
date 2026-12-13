// IPv4/IPv6 parsing, CIDR membership and the /24 (v4) or /64 (v6) "neighbourhood"
// string, formatted exactly like Python's ipaddress module.

function parseV4(s) {
  const p = s.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x)) return null;
    const v = Number(x);
    if (v > 255 || (x.length > 1 && x[0] === "0")) return null;
    n = n * 256 + v;
  }
  return n; // 0..2^32-1 as a JS number
}

function parseV6(s) {
  // returns array of 8 hextets or null
  if (s.includes("%")) s = s.split("%")[0];
  let tail4 = null;
  const lastColon = s.lastIndexOf(":");
  if (s.includes(".") && lastColon >= 0) {
    tail4 = parseV4(s.slice(lastColon + 1));
    if (tail4 === null) return null;
    s = s.slice(0, lastColon + 1) + "0:0";
  }
  const dbl = s.split("::");
  if (dbl.length > 2) return null;
  const parsePart = (part) => (part === "" ? [] : part.split(":"));
  const head = parsePart(dbl[0]);
  const tail = dbl.length === 2 ? parsePart(dbl[1]) : [];
  const groups = dbl.length === 2 ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  if (groups.length !== 8) return null;
  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  if (tail4 !== null) {
    out[6] = Math.floor(tail4 / 65536);
    out[7] = tail4 % 65536;
  }
  return out;
}

export function parseIP(s) {
  if (typeof s !== "string") return null;
  s = s.trim();
  const v4 = parseV4(s);
  if (v4 !== null) return { v: 4, n: v4 };
  const v6 = parseV6(s);
  if (v6 !== null) return { v: 6, h: v6 };
  return null;
}

function v6Bits(h, bits) {
  // keep the first `bits` bits of 8 hextets
  const out = h.slice();
  for (let i = 0; i < 8; i++) {
    const lo = i * 16;
    if (bits <= lo) out[i] = 0;
    else if (bits < lo + 16) out[i] &= (0xffff << (16 - (bits - lo))) & 0xffff;
  }
  return out;
}

export function compressV6(h) {
  // RFC 5952 / Python ipaddress: longest run (>1) of zero hextets becomes "::"
  let best = -1, bestLen = 0, cur = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (h[i] === 0) {
      if (cur < 0) cur = i;
      curLen++;
      if (curLen > bestLen) { best = cur; bestLen = curLen; }
    } else { cur = -1; curLen = 0; }
  }
  const hex = h.map((x) => x.toString(16));
  if (bestLen > 1) {
    const left = hex.slice(0, best).join(":");
    const right = hex.slice(best + bestLen).join(":");
    return `${left}::${right}`;
  }
  return hex.join(":");
}

export function subnetOf(ip) {
  const a = parseIP(ip);
  if (!a) return ip;
  if (a.v === 4) {
    const n = a.n - (a.n % 256);
    return `${Math.floor(n / 16777216)}.${Math.floor(n / 65536) % 256}.${Math.floor(n / 256) % 256}.0/24`;
  }
  return `${compressV6(v6Bits(a.h, 64))}/64`;
}

function parseCidr(c) {
  const [addr, plenS] = c.split("/");
  const a = parseIP(addr);
  if (!a) throw new Error(`bad CIDR ${c}`);
  const plen = plenS === undefined ? (a.v === 4 ? 32 : 128) : Number(plenS);
  if (a.v === 4) {
    const size = 2 ** (32 - plen);
    return { v: 4, lo: a.n - (a.n % size), size };
  }
  return { v: 6, net: v6Bits(a.h, plen), plen };
}

export class NetClassifier {
  constructor(nets) {
    this.nets = nets.map(parseCidr);
    this.cache = new Map();
  }
  isInternal(ip) {
    let r = this.cache.get(ip);
    if (r === undefined) {
      const a = parseIP(ip);
      r = false;
      if (a) {
        for (const n of this.nets) {
          if (n.v !== a.v) continue;
          if (a.v === 4 ? a.n >= n.lo && a.n < n.lo + n.size
                        : v6Bits(a.h, n.plen).every((x, i) => x === n.net[i])) { r = true; break; }
        }
      }
      this.cache.set(ip, r);
    }
    return r;
  }
}
