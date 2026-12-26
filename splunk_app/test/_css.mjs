// The page's style sheet (src/ui/style.css) applied to elements of a rendered page (test/_dom.mjs) as a browser's cascade
// would, without layout: the rules whose selectors match an element, then its inline style, by importance, specificity and
// source order, give its declared values; custom properties (var(--x)) are taken from the element or its nearest ancestor
// that declares them. A source check: what the rules declare, matched to the rendered elements, not what a browser draws.
//
// What it reads, and what it refuses rather than misread (an error names the rule):
// - selectors: tags, classes, ids, attributes ([a], [a="v"], ^= $= *= ~= |=), the descendant, child and sibling combinators,
//   selector lists, :not(), :is(), :where(), :has() with one compound (optionally after >), :first-child, :last-child,
//   :only-child, :nth-child(), :nth-last-child(), the -of-type ones, :empty, :root, :disabled, :enabled, :checked, :link and
//   :any-link; a user-state pseudo-class (:hover, :focus, :focus-visible, :focus-within, :active, :visited, :target...) is
//   taken as not matching (the page as rendered, nothing hovered or focused), and a pseudo-element's rule (::before, :after)
//   is not the element's. Any other pseudo-class is refused.
// - @media: evaluated for a screen of a given width and height and given user preferences (style(el, media); mediaCases()
//   lists the settings the sheet's own queries tell apart). print and other media types do not apply. A media feature it
//   cannot evaluate is refused. @supports: evaluated as a browser that supports every property, value and selector named.
//   @keyframes, @font-face, @page, @property and @counter-style hold no element rules and are skipped; @layer, @container,
//   @scope, @import, other at-rules and nested rules would change which rules apply and are refused.
// - shorthands: background (its colour and image), overflow, margin, padding, inset, border-radius and mask (its image) are
//   read as their longhands, so a later longhand changes the shorthand's part and a later shorthand resets its longhands, as
//   in a browser; style() gives the longhands, not the shorthand. The logical size, margin, padding and inset properties are
//   read as the physical ones of a horizontal, left-to-right page (inline-size as width ...), and the prefixed names Chromium
//   takes as the same property as those (-webkit-clip-path as clip-path, -webkit-transform, -webkit-filter, -webkit-mask...).
//   Other shorthands (border, font, flex ...) are kept as written, as their own properties.
// - inline styles: the element's style attribute and the properties a script set on its style object (Preact's style prop).
import { readFileSync } from "node:fs";

// ---- the sheet's text ----

// text split at the top-level occurrences of `sep` (a character), outside quotes, parentheses and brackets
function splitTop(s, sep) {
  const out = [];
  let depth = 0, quote = null, cur = "";
  for (const ch of s) {
    if (quote) { if (ch === quote) quote = null; cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if (ch === "(" || ch === "[") depth++;
    if (ch === ")" || ch === "]") depth--;
    if (ch === sep && !depth) { out.push(cur); cur = ""; } else cur += ch;
  }
  out.push(cur);
  return out;
}
const IMPORTANT = /\s*!\s*important\s*$/i;
/** Declarations "a: b; c: d !important" as [[property, value, important]]. */
export function parseDecls(text) {
  return splitTop(text, ";").map((d) => d.trim()).filter(Boolean).map((d) => {
    const k = d.indexOf(":");
    if (k < 0) throw new Error(`_css.mjs: cannot read the declaration "${d}"`);
    const name = d.slice(0, k).trim(), value = d.slice(k + 1).trim();
    return [name.startsWith("--") ? name : name.toLowerCase(), value.replace(IMPORTANT, ""), IMPORTANT.test(value)];
  });
}
const SKIPPED_AT = /^@(-webkit-)?(keyframes|font-face|page|property|counter-style|font-feature-values|font-palette-values)\b/i;
const IGNORED_STATEMENT = /^@(charset|namespace)\b/i;

/**
 * The rules of a style sheet: [{ selectors: [text], decls: [[property, value, important]], order, when: [{ at: "media" |
 * "supports", query }] }] (when: the @media and @supports blocks the rule is in).
 */
export function parseCss(text) {
  const src = text.replace(/\/\*[\s\S]*?\*\//g, "");
  const rules = [];
  let order = 0;
  const statement = (st) => {
    if (!st || IGNORED_STATEMENT.test(st)) return;
    throw new Error(`_css.mjs: the statement "${st}" is not read (it would change which rules apply)`);
  };
  const walk = (s, when) => {
    let i = 0;
    while (i < s.length) {
      const open = s.indexOf("{", i);
      // statements before the block (@import, @layer a, b; ...) end at a semicolon
      let head = s.slice(i, open < 0 ? s.length : open);
      const semi = head.lastIndexOf(";");
      if (semi >= 0) { for (const st of head.slice(0, semi).split(";")) statement(st.trim()); head = head.slice(semi + 1); }
      if (open < 0) { if (head.trim()) throw new Error(`_css.mjs: cannot read "${head.trim()}"`); break; }
      const prelude = head.trim();
      // the block's end, nested blocks included
      let depth = 1, j = open + 1;
      for (; j < s.length && depth; j++) depth += s[j] === "{" ? 1 : s[j] === "}" ? -1 : 0;
      const body = s.slice(open + 1, j - 1);
      const at = /^@([\w-]+)\s*([\s\S]*)$/.exec(prelude);
      if (at && at[1].toLowerCase() === "media") walk(body, [...when, { at: "media", query: at[2].trim() }]);
      else if (at && at[1].toLowerCase() === "supports") walk(body, [...when, { at: "supports", query: at[2].trim() }]);
      else if (at && SKIPPED_AT.test(prelude)) { /* no element rules */ }
      else if (at) throw new Error(`_css.mjs: the at-rule "${prelude}" is not read (it would change which rules apply)`);
      else {
        if (body.includes("{")) throw new Error(`_css.mjs: the nested rules in "${prelude}" are not read`);
        rules.push({ selectors: splitTop(prelude, ",").map((x) => x.trim()).filter(Boolean), decls: parseDecls(body), order: order++, when });
      }
      i = j;
    }
  };
  walk(src, []);
  return rules;
}

// ---- @media and @supports ----

// the discrete media features and their values (the first: the default, a desktop browser with no preference set)
const DISCRETE = {
  "prefers-color-scheme": ["light", "dark"], "prefers-reduced-motion": ["no-preference", "reduce"],
  "prefers-contrast": ["no-preference", "more", "less", "custom"], "prefers-reduced-transparency": ["no-preference", "reduce"],
  "forced-colors": ["none", "active"], "inverted-colors": ["none", "inverted"], hover: ["hover", "none"], "any-hover": ["hover", "none"],
  pointer: ["fine", "coarse", "none"], "any-pointer": ["fine", "coarse", "none"], scripting: ["enabled"], update: ["fast"],
  "display-mode": ["browser"], "color-gamut": ["srgb"],
};
/** The media a style() call evaluates @media rules for by default: a 1280 by 800 px screen, no preference set. */
export const DEFAULT_MEDIA = Object.freeze({ type: "screen", width: 1280, height: 800,
  ...Object.fromEntries(Object.entries(DISCRETE).map(([k, v]) => [k, v[0]])) });

// a group's items: "(...)" groups and words, at the top level
function groups(s) {
  const items = [];
  let i = 0;
  while (i < s.length) {
    if (/\s/.test(s[i])) { i++; continue; }
    if (s[i] === "(") {
      let d = 1, j = i + 1;
      for (; j < s.length && d; j++) d += s[j] === "(" ? 1 : s[j] === ")" ? -1 : 0;
      items.push({ group: s.slice(i + 1, j - 1).trim() });
      i = j;
      continue;
    }
    const w = /^[a-zA-Z-]+/.exec(s.slice(i));
    if (!w) throw new Error(`_css.mjs: cannot read the condition "${s}"`);
    items.push({ word: w[0].toLowerCase() });
    i += w[0].length;
  }
  return items;
}
// not X | X (and X)* | X (or X)*, X a group read by `leaf` (or a word followed by a group, read by `fn`)
function condition(s, leaf, fn) {
  const items = groups(s);
  const value = (k) => {
    const it = items[k];
    if (it?.group !== undefined) return [leaf(it.group), k + 1];
    if (it?.word && items[k + 1]?.group !== undefined && fn) return [fn(it.word, items[k + 1].group), k + 2];
    throw new Error(`_css.mjs: cannot read the condition "${s}"`);
  };
  if (items[0]?.word === "not") { const [v, k] = value(1); if (k !== items.length) throw new Error(`_css.mjs: cannot read the condition "${s}"`); return !v; }
  let [r, k] = value(0);
  while (k < items.length) {
    const op = items[k].word;
    if (op !== "and" && op !== "or") throw new Error(`_css.mjs: cannot read the condition "${s}"`);
    const [v, next] = value(k + 1);
    r = op === "and" ? r && v : r || v;
    k = next;
  }
  return r;
}
const length = (v) => {
  const m = /^(-?[\d.]+)(px|em|rem)?$/.exec(String(v).trim());
  if (!m || (!m[2] && Number(m[1]) !== 0)) throw new Error(`_css.mjs: cannot read the length "${v}" in a media query`);
  return Number(m[1]) * (m[2] === "em" || m[2] === "rem" ? 16 : 1);
};
const RANGE = { width: (m) => m.width, height: (m) => m.height };
const compare = (a, op, b) => (op === "<" ? a < b : op === "<=" ? a <= b : op === ">" ? a > b : op === ">=" ? a >= b : a === b);
const flip = { "<": ">", "<=": ">=", ">": "<", ">=": "<=", "=": "=" };
function mediaFeature(g, media) {
  if (g.startsWith("(") || /^not\s/i.test(g)) return condition(g, (x) => mediaFeature(x, media));
  const f = g.toLowerCase();
  let m = /^([a-z-]+)\s*:\s*(.+)$/.exec(f);
  if (m) {
    const [, name, value] = m;
    const range = /^(min|max)-(width|height)$/.exec(name);
    if (range) return compare(RANGE[range[2]](media), range[1] === "min" ? ">=" : "<=", length(value));
    if (RANGE[name]) return RANGE[name](media) === length(value);
    if (name === "orientation") return value === (media.height >= media.width ? "portrait" : "landscape");
    if (DISCRETE[name]) return media[name] === value.trim();
    throw new Error(`_css.mjs: cannot evaluate the media feature "${g}"`);
  }
  if (DISCRETE[f]) return !["none", "no-preference"].includes(media[f]);
  if (RANGE[f]) return RANGE[f](media) > 0;
  // range syntax: (width >= 600px), (600px <= width < 900px)
  m = /^([^<>=]+?)\s*(<=|>=|<|>|=)\s*([^<>=]+?)(?:\s*(<=|>=|<|>|=)\s*([^<>=]+))?$/.exec(f);
  if (m) {
    const [, a, op1, b, op2, c] = m;
    if (RANGE[b?.trim()] && op2) return compare(length(a), op1, RANGE[b.trim()](media)) && compare(RANGE[b.trim()](media), op2, length(c));
    if (RANGE[a.trim()] && !op2) return compare(RANGE[a.trim()](media), op1, length(b));
    if (RANGE[b.trim()] && !op2) return compare(RANGE[b.trim()](media), flip[op1], length(a));
  }
  throw new Error(`_css.mjs: cannot evaluate the media feature "${g}"`);
}
/** Whether the @media query list `q` holds for `media` ({ type, width, height, and the discrete features }). */
export function mediaMatches(q, media = DEFAULT_MEDIA) {
  return splitTop(q, ",").some((one) => {
    const s = one.trim();
    const m = /^(?:(not|only)\s+)?([a-zA-Z-]+)(?:\s+and\s+([\s\S]+))?$/.exec(s);
    if (m && !["not", "only"].includes(m[2].toLowerCase()) && !s.startsWith("(")) {
      const type = m[2].toLowerCase();
      const r = (type === "all" || type === media.type) && (m[3] ? condition(m[3], (x) => mediaFeature(x, media)) : true);
      return m[1]?.toLowerCase() === "not" ? !r : r;
    }
    return condition(s, (x) => mediaFeature(x, media));
  });
}
// @supports: a browser that supports every property, value and selector named (selector(), font-tech() ...)
const supportsMatches = (q) => condition(q, (g) => (/^[\w-]+\s*:/.test(g) ? true : supportsMatches(g)), () => true);
const applies = (rule, media) => rule.when.every((w) => (w.at === "media" ? mediaMatches(w.query, media) : supportsMatches(w.query)));

// ---- selectors ----

// a selector as compounds from the right: [{ compound, comb }], comb the combinator to the compound on its left ("" a
// descendant, ">" a child, "+" the next sibling, "~" a later sibling)
function steps(sel) {
  const parts = [];
  let depth = 0, quote = null, cur = "", comb = "";
  const flush = () => { if (cur.trim()) { parts.push({ compound: cur.trim(), comb }); comb = ""; } cur = ""; };
  for (const ch of sel) {
    if (quote) { if (ch === quote) quote = null; cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if (ch === "(" || ch === "[") depth++;
    if (ch === ")" || ch === "]") depth--;
    if (!depth && " >+~".includes(ch)) { flush(); if (ch !== " ") comb = ch; continue; }
    cur += ch;
  }
  flush();
  return parts.reverse();
}

const LEGACY_ELEMENTS = new Set(["before", "after", "first-line", "first-letter"]);
// the simple selectors of a compound: [{ kind: tag|class|id|attr|pseudo|element, ... }]
function simples(compound) {
  const out = [];
  const re = /(\*|[a-zA-Z][\w-]*)|\.([\w-]+)|#([\w-]+)|\[([\w-]+)(?:([~^$*|]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]*))\s*)?\]|::([\w-]+)|:([\w-]+)(?:\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\))?/y;
  let i = 0;
  while (i < compound.length) {
    re.lastIndex = i;
    const m = re.exec(compound);
    if (!m) throw new Error(`_css.mjs: cannot read the selector "${compound}" at ${i}`);
    if (m[1]) out.push({ kind: "tag", name: m[1].toLowerCase() });
    else if (m[2]) out.push({ kind: "class", name: m[2] });
    else if (m[3]) out.push({ kind: "id", name: m[3] });
    else if (m[4]) out.push({ kind: "attr", name: m[4], op: m[5] || null, value: m[6] ?? m[7] ?? m[8] ?? null });
    else if (m[9]) out.push({ kind: "element", name: m[9] });
    else if (LEGACY_ELEMENTS.has(m[10].toLowerCase())) out.push({ kind: "element", name: m[10] });
    else out.push({ kind: "pseudo", name: m[10].toLowerCase(), arg: m[11] ?? null });
    i = re.lastIndex;
  }
  return out;
}

const STATE = new Set(["hover", "focus", "focus-visible", "focus-within", "active", "visited", "target", "target-within", "autofill",
  "user-invalid", "user-valid", "playing", "paused", "fullscreen", "modal", "popover-open"]);
const classes = (el) => (el.getAttribute("class") || "").split(/\s+/).filter(Boolean);
const elements = (nodes) => nodes.filter((c) => c.nodeType === 1);
// an+b (odd, even, 3, 2n+1, -n+3) holding for position i (1-based)
function nth(expr, i) {
  const e = expr.replace(/\s+/g, "").toLowerCase();
  if (/\bof\b/.test(expr)) throw new Error(`_css.mjs: ":nth-child(${expr})" with "of" is not read`);
  if (e === "odd") return i % 2 === 1;
  if (e === "even") return i % 2 === 0;
  const m = /^([+-]?\d*)n([+-]\d+)?$/.exec(e);
  if (!m) return Number(e) === i;
  const a = m[1] === "" || m[1] === "+" ? 1 : m[1] === "-" ? -1 : Number(m[1]), b = Number(m[2] || 0);
  return a === 0 ? i === b : (i - b) / a >= 0 && Number.isInteger((i - b) / a);
}
function matchesSimple(el, s) {
  switch (s.kind) {
    case "tag": return s.name === "*" || el.localName === s.name;
    case "class": return classes(el).includes(s.name);
    case "id": return el.id === s.name;
    case "attr": {
      if (!el.hasAttribute(s.name)) return false;
      const v = el.getAttribute(s.name);
      return !s.op || (s.op === "=" ? v === s.value : s.op === "~=" ? v.split(/\s+/).includes(s.value) : s.op === "^=" ? v.startsWith(s.value)
        : s.op === "$=" ? v.endsWith(s.value) : s.op === "*=" ? v.includes(s.value) : v === s.value || v.startsWith(`${s.value}-`));
    }
    case "element": return false; // ::before, ::placeholder: a rule for a pseudo-element, not for the element itself
    case "pseudo": {
      const sibs = el.parentNode ? elements(el.parentNode.childNodes) : [el];
      const typed = sibs.filter((c) => c.localName === el.localName);
      switch (s.name) {
        case "not": return !splitTop(s.arg, ",").some((x) => matches(el, x.trim()));
        case "is": case "where": case "matches": case "any": case "-webkit-any": return splitTop(s.arg, ",").some((x) => matches(el, x.trim()));
        case "has": return splitTop(s.arg, ",").some((x) => {
          const rel = x.trim(), child = rel.startsWith(">"), sel = child ? rel.slice(1).trim() : rel;
          if (/^[+~]/.test(rel) || steps(sel).length !== 1) throw new Error(`_css.mjs: ":has(${s.arg})" is not read (one compound, or > one compound)`);
          const pool = child ? elements(el.childNodes) : (() => { const a = []; const w = (n) => { for (const c of elements(n.childNodes)) { a.push(c); w(c); } }; w(el); return a; })();
          return pool.some((c) => matchesCompound(c, sel));
        });
        case "disabled": return el.hasAttribute("disabled");
        case "enabled": return ["button", "input", "select", "textarea", "option", "optgroup", "fieldset"].includes(el.localName) && !el.hasAttribute("disabled");
        case "checked": return !!el.checked;
        case "link": case "any-link": return ["a", "area"].includes(el.localName) && el.hasAttribute("href");
        case "root": return !el.parentNode || el.parentNode.nodeType !== 1;
        case "empty": return !el.childNodes.some((c) => c.nodeType === 1 || (c.nodeType === 3 && c.data));
        case "first-child": return sibs[0] === el;
        case "last-child": return sibs.at(-1) === el;
        case "only-child": return sibs.length === 1;
        case "first-of-type": return typed[0] === el;
        case "last-of-type": return typed.at(-1) === el;
        case "only-of-type": return typed.length === 1;
        case "nth-child": return nth(s.arg, sibs.indexOf(el) + 1);
        case "nth-last-child": return nth(s.arg, sibs.length - sibs.indexOf(el));
        case "nth-of-type": return nth(s.arg, typed.indexOf(el) + 1);
        case "nth-last-of-type": return nth(s.arg, typed.length - typed.indexOf(el));
        default:
          if (STATE.has(s.name)) return false; // a user state the rendered page is not in
          throw new Error(`_css.mjs: the pseudo-class ":${s.name}" is not read`);
      }
    }
    default: return false;
  }
}
const matchesCompound = (el, compound) => simples(compound).every((s) => matchesSimple(el, s));

/** Whether element `el` matches selector `sel` (one selector, not a list). */
export function matches(el, sel) {
  const st = steps(sel);
  const go = (node, k) => {
    if (!node || node.nodeType !== 1 || !matchesCompound(node, st[k].compound)) return false;
    if (k === st.length - 1) return true;
    if (st[k].comb === ">") return go(node.parentNode, k + 1);
    const before = node.parentNode ? elements(node.parentNode.childNodes.slice(0, node.parentNode.childNodes.indexOf(node))) : [];
    if (st[k].comb === "+") return go(before.at(-1), k + 1);
    if (st[k].comb === "~") return before.some((c) => go(c, k + 1));
    for (let a = node.parentNode; a && a.nodeType === 1; a = a.parentNode) if (go(a, k + 1)) return true;
    return false;
  };
  return go(el, 0);
}

// specificity [ids, classes + attributes + pseudo-classes, tags + pseudo-elements]; :not(), :is() and :has() count their most
// specific argument, :where() nothing
function specificity(sel) {
  const sp = [0, 0, 0];
  for (const { compound } of steps(sel)) {
    for (const s of simples(compound)) {
      if (s.kind === "id") sp[0]++;
      else if (s.kind === "class" || s.kind === "attr") sp[1]++;
      else if (s.kind === "pseudo" && ["not", "is", "matches", "any", "-webkit-any", "has"].includes(s.name)) {
        const best = splitTop(s.arg, ",").map((x) => specificity(x.trim().replace(/^>\s*/, ""))).sort(cmp).at(-1);
        for (const i of [0, 1, 2]) sp[i] += best[i];
      } else if (s.kind === "pseudo" && s.name === "where") { /* nothing */ }
      else if (s.kind === "pseudo") sp[1]++;
      else if (s.kind === "tag" && s.name !== "*") sp[2]++;
      else if (s.kind === "element") sp[2]++;
    }
  }
  return sp;
}
const cmp = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

// ---- values ----

const WIDE = new Set(["inherit", "initial", "unset", "revert", "revert-layer"]);
const words = (v) => splitTop(String(v).trim().replace(/\s+/g, " "), " ").map((x) => x.trim()).filter(Boolean);
const NAMED = new Set(("transparent currentcolor aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue "
  + "blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan "
  + "darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon "
  + "darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue "
  + "firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink "
  + "indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow "
  + "lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue "
  + "lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen "
  + "mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy "
  + "oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru "
  + "pink plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver "
  + "skyblue slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke "
  + "yellow yellowgreen").split(" "));
const isColor = (t) => /^#[0-9a-f]{3,8}$/i.test(t) || /^(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)\(/i.test(t) || NAMED.has(t.toLowerCase());
const isImage = (t) => /^(url|image|image-set|cross-fade|element|(repeating-)?(linear|radial|conic)-gradient)\(/i.test(t);
// the last layer of a background or mask
const lastLayer = (v) => words(splitTop(v, ",").at(-1));
const imagesOf = (v) => { const imgs = splitTop(v, ",").map((l) => words(l).find(isImage)).filter(Boolean); return imgs.length ? imgs.join(", ") : "none"; };
// 1-4 values: top, right, bottom, left
const box = (names) => (v) => { const w = words(v); const [t, r = t, b = t, l = r] = w; return Object.fromEntries(names.map((n, i) => [n, [t, r, b, l][i]])); };
const pair = (a, b) => (v) => { const [x, y = x] = words(v); return { [a]: x, [b]: y }; };
const SIDES = ["top", "right", "bottom", "left"];
const SHORTHANDS = {
  background: (v) => ({ "background-color": lastLayer(v).find(isColor) ?? "transparent", "background-image": imagesOf(v) }),
  overflow: pair("overflow-x", "overflow-y"),
  margin: box(SIDES.map((s) => `margin-${s}`)), padding: box(SIDES.map((s) => `padding-${s}`)), inset: box(SIDES),
  "border-radius": (v) => {
    const [h, vert] = splitTop(v, "/").map((x) => box(["a", "b", "c", "d"])(x.trim()));
    return Object.fromEntries(["top-left", "top-right", "bottom-right", "bottom-left"].map((c, i) => {
      const k = "abcd"[i];
      return [`border-${c}-radius`, vert ? `${h[k]} ${vert[k]}` : h[k]];
    }));
  },
  mask: (v) => ({ "mask-image": imagesOf(v) }),
  "margin-inline": pair("margin-left", "margin-right"), "margin-block": pair("margin-top", "margin-bottom"),
  "padding-inline": pair("padding-left", "padding-right"), "padding-block": pair("padding-top", "padding-bottom"),
  "inset-inline": pair("left", "right"), "inset-block": pair("top", "bottom"),
};
const LONGHANDS = Object.fromEntries(Object.entries(SHORTHANDS).map(([k, f]) => [k, Object.keys(f(k === "border-radius" ? "0" : "x"))]));
// logical properties as the physical ones of a horizontal, left-to-right page
const ALIASES = { "inline-size": "width", "block-size": "height", "min-inline-size": "min-width", "max-inline-size": "max-width",
  "min-block-size": "min-height", "max-block-size": "max-height", "margin-inline-start": "margin-left", "margin-inline-end": "margin-right",
  "margin-block-start": "margin-top", "margin-block-end": "margin-bottom", "padding-inline-start": "padding-left",
  "padding-inline-end": "padding-right", "padding-block-start": "padding-top", "padding-block-end": "padding-bottom",
  "inset-inline-start": "left", "inset-inline-end": "right", "inset-block-start": "top", "inset-block-end": "bottom",
  // prefixed names Chromium takes as the same property
  "-webkit-clip-path": "clip-path", "-webkit-transform": "transform", "-webkit-filter": "filter", "-webkit-mask": "mask",
  "-webkit-mask-image": "mask-image", "-webkit-backdrop-filter": "backdrop-filter" };

/** A colour as lower-case #rrggbb when it is a hex or an opaque rgb() / rgba() colour; otherwise as written, lower-case. */
export function normColor(v) {
  const s = String(v ?? "").trim().toLowerCase();
  let m = /^#([0-9a-f])([0-9a-f])([0-9a-f])$/.exec(s);
  if (m) return `#${m[1]}${m[1]}${m[2]}${m[2]}${m[3]}${m[3]}`;
  m = /^rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)\s*(?:[,/]\s*([\d.]+%?))?\s*\)$/.exec(s);
  if (m && (m[4] === undefined || parseFloat(m[4]) === (m[4].endsWith("%") ? 100 : 1))) return `#${[m[1], m[2], m[3]].map((x) => Number(x).toString(16).padStart(2, "0")).join("")}`;
  return s;
}

// an element's inline style: its style attribute, and what a script set on its style object (test/_dom.mjs keeps them as
// properties; Preact sets style.cssText for a string, style[name] or style.setProperty(name) for an object)
function inlineDecls(el) {
  const out = [];
  const attr = el.getAttribute?.("style");
  if (attr) out.push(...parseDecls(attr));
  const st = el.style;
  if (st && typeof st === "object") {
    if (st.cssText) out.push(...parseDecls(st.cssText));
    for (const [k, v] of Object.entries(st)) {
      if (k === "cssText" || typeof v === "function" || v === null || v === undefined || v === "") continue;
      const name = k.startsWith("--") ? k : k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
      out.push([name, String(v).replace(IMPORTANT, ""), IMPORTANT.test(String(v))]);
    }
  }
  return out;
}

/**
 * The style sheet as applied: style(el, media) gives { property: value } for element `el` (the winning declaration of each
 * property among the rules that match it and apply to `media`, and its inline style), with var(--x) replaced by the custom
 * property's value on el or its nearest ancestor (custom properties inherit), and the shorthands named above as their
 * longhands. media: DEFAULT_MEDIA with some features changed ({ width: 900 }); mediaCases() lists those the sheet's @media
 * rules tell apart. rulesFor(el, media) lists the matching selectors.
 */
export function styleSheet(text = readFileSync(new URL("../src/ui/style.css", import.meta.url), "utf8")) {
  const rules = parseCss(text);
  const declared = (el, media) => {
    const m = { ...DEFAULT_MEDIA, ...media };
    const hits = [];
    for (const r of rules) if (applies(r, m)) for (const sel of r.selectors) if (matches(el, sel)) hits.push({ sel, sp: specificity(sel), order: r.order, decls: r.decls });
    hits.sort((a, b) => cmp(a.sp, b.sp) || a.order - b.order);
    // normal declarations of the rules, then of the inline style, then important ones of the rules, then of the inline style
    const list = [];
    for (const h of hits) for (const [k, v, imp] of h.decls) list.push({ k, v, rank: imp ? 2 : 0 });
    for (const [k, v, imp] of inlineDecls(el)) list.push({ k, v, rank: imp ? 3 : 1 });
    list.sort((a, b) => a.rank - b.rank); // stable: the order above within a rank
    const out = {};
    for (const { k, v } of list) {
      const name = ALIASES[k] ?? k;
      if (SHORTHANDS[name]) for (const part of LONGHANDS[name]) out[part] = { v, from: name, part };
      else out[name] = { v };
    }
    return { out, hits };
  };
  const custom = (el, name, media) => {
    for (let n = el; n && n.nodeType === 1; n = n.parentNode) { const d = declared(n, media).out[name]; if (d !== undefined) return d.v; }
    return undefined;
  };
  const resolve = (el, v, media) => {
    let s = String(v);
    for (let i = 0; i < 10 && s.includes("var("); i++) s = s.replace(/var\((--[\w-]+)(?:,\s*([^()]*(?:\([^()]*\))?[^()]*))?\)/g, (_, name, fb) => custom(el, name, media) ?? fb ?? "");
    return s.trim();
  };
  return {
    rules,
    style(el, media = {}) {
      const { out } = declared(el, media);
      return Object.fromEntries(Object.entries(out).map(([k, d]) => {
        const v = resolve(el, d.v, media);
        return [k, !d.from ? v : WIDE.has(v.toLowerCase()) ? v.toLowerCase() : SHORTHANDS[d.from](v)[d.part]];
      }));
    },
    rulesFor: (el, media = {}) => declared(el, media).hits.map((h) => h.sel),
    /**
     * The media settings the sheet's @media rules tell apart: widths (and heights) at, just below and just above each length
     * its queries name, plus 320 and 2560 px wide, each with every value of each discrete feature its queries name.
     */
    mediaCases() {
      const queries = rules.flatMap((r) => r.when.filter((w) => w.at === "media").map((w) => w.query.toLowerCase()));
      const sizes = (dim, base) => {
        const set = new Set(base);
        for (const q of queries) for (const m of q.matchAll(new RegExp(`${dim}[^()]*?(-?[\\d.]+(?:px|r?em))|(-?[\\d.]+(?:px|r?em))[^()]*?${dim}`, "g"))) {
          const n = length(m[1] ?? m[2]);
          for (const x of [n - 1, n, n + 1]) set.add(x);
        }
        return [...set].sort((a, b) => a - b);
      };
      const discrete = Object.keys(DISCRETE).filter((k) => queries.some((q) => q.includes(k)));
      let cases = sizes("width", [320, 1280, 2560]).flatMap((width) => sizes("height", [800]).map((height) => ({ width, height })));
      for (const k of discrete) cases = cases.flatMap((c) => DISCRETE[k].map((v) => ({ ...c, [k]: v })));
      return cases;
    },
  };
}
