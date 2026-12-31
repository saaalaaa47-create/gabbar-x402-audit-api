// Website audit logic — pure, testable, no payment code here.
// SSRF guard: public http(s) URLs only, private/loopback hosts blocked,
// credentials rejected, every redirect target re-validated (max 3),
// 8s timeout per hop, body streamed and truncated at 512KB (not fully
// downloaded first). DNS is checked before each hop; a rebinding race
// between lookup and connect remains a known limit (see README).
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { domainToUnicode } from "node:url";

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) ||
      (a === 192 && b === 0) || (a === 198 && b === 51) || (a === 203 && b === 0);
  }
  const v = ip.toLowerCase().replace(/^::ffff:/, "");
  if (net.isIPv4(v)) return isPrivateIp(v);
  const mapped = v.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mapped && ip.toLowerCase().startsWith("::ffff:")) {
    const hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16);
    return isPrivateIp(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  return v === "::1" || v === "::" || v.startsWith("fe8") || v.startsWith("fe9") ||
    v.startsWith("fea") || v.startsWith("feb") || v.startsWith("fc") || v.startsWith("fd") ||
    v.startsWith("ff") || v.startsWith("2001:db8");
}

export async function assertPublicUrl(raw) {
  const u = new URL(raw);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("only http/https URLs");
  if (u.username || u.password) throw new Error("URLs with embedded credentials are not auditable");
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal"))
    throw new Error("local/internal hosts are not auditable");
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error("private IP URLs are not auditable");
  } else {
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs.length || addrs.some((a) => isPrivateIp(a.address)))
      throw new Error("host resolves to a private address");
  }
  return u;
}

const FIX_GUIDANCE = {
  https: "Serve the page over HTTPS and redirect http to https.",
  status_200: "Return HTTP 200 for the canonical page URL.",
  title: "Use a descriptive <title> of 10-70 characters.",
  meta_description: 'Add <meta name="description"> of 50-170 characters.',
  viewport_mobile: 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
  single_h1: "Use exactly one <h1> for the page topic.",
  img_alt: 'Give every informative <img> a short alt="..." text; decorative images use alt="" (empty, present).',
  fast_first_byte: "Reduce server response time (target under 2s to fetch).",
  compression_or_cache: "Enable gzip/brotli compression or send Cache-Control headers.",
  og_title: 'Add <meta property="og:title" content="...">.',
  og_image: 'Add <meta property="og:image" content="https://.../share.png">.',
  canonical: 'Add <link rel="canonical" href="https://.../this-page">.',
  json_ld: 'Add valid JSON-LD: <script type="application/ld+json"> with @context https://schema.org and an @type entity (broken/empty {} blocks do not count).',
  html_lang: 'Set <html lang="en"> (or the page language).',
  llms_present: "Publish /llms.txt at the site root (text/plain, UTF-8).",
  llms_h1: "Start /llms.txt with an H1: # Site name.",
  llms_summary: "Add a blockquote summary after the H1: > What this site is.",
  llms_links: "List at least 3 key pages as markdown links: - [Name](url): note.",
  llms_sections: "Group links under H2 sections: ## Key pages.",
  robots_present: "Publish /robots.txt at the site root.",
  sitemap_declared: "Add a Sitemap: https://.../sitemap.xml line to /robots.txt.",
  lang: 'Set <html lang="en"> (or the page language).',
  charset: 'Add <meta charset="utf-8"> as the first head element.',
  open_graph: 'Add og:title and og:image meta tags for sharing/agents.',
  heading_structure: "Add <h2> section headings under the single <h1>.",
  links_present: "Link at least 3 key pages from the homepage.",
  form_labels: "Label every form field with <label for=id>, a wrapping <label>, aria-label or aria-labelledby (placeholder alone is not a label).",
  heading_order: "Keep heading levels in order (h1 then h2 then h3); do not skip levels or leave headings empty.",
  link_text: "Give every link descriptive text or aria-label (not empty, not 'click here'/'read more').",
  button_name: "Give every <button> visible text or aria-label so it has an accessible name.",
  ai_crawlers_allowed: "Allow the AI crawlers you want citing you (13 checked: GPTBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot, OAI-SearchBot and more) in /robots.txt.",
};
export const fixDetailsFor = (checks) =>
  checks.filter((c) => !c.pass).map((c) => ({ id: c.id, fix: c.fix || FIX_GUIDANCE[c.id] || `Fix ${c.id}` }));


// --- WCAG static subset (v7) ---
// Static HTML only: checks what source markup can prove. Rendered
// contrast (1.4.3), keyboard/focus, reflow and screen-reader output need
// a rendered page and are reported in notChecked, never claimed as
// passed. v9 adds contrastStatic: a ratio estimate from colours declared
// in <style>/inline styles only, explicitly not rendered contrast and
// not counted in the 6-check score.
// v10 deterministic scoring evidence: every score ships its formula,
// inputs and failed check ids so a buyer can recompute it exactly.
// No randomness, no model judgement: same checks -> same score.
export const gradeFor = (score) =>
  score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
export function scoringEvidence(checks) {
  const total = checks.length;
  const passedChecks = checks.filter((c) => c.pass).length;
  return { method: "equal-weight checks: score = round(passedChecks/totalChecks*100)",
    deterministic: true, totalChecks: total, passedChecks,
    failedChecks: checks.filter((c) => !c.pass).map((c) => c.id),
    pointsPerCheck: total ? Math.round((100 / total) * 100) / 100 : 0,
    score: total ? Math.round((passedChecks / total) * 100) : 0 };
}
export const weightedScoring = (method, components, score) =>
  ({ method, deterministic: true, components, score });

const attrOf = (tag, name) => {
  const m = tag.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i"));
  return m ? (m[1] ?? m[2] ?? m[3] ?? "") : null;
};
const textOf = (inner) => inner.replace(/<[^>]+>/g, " ").replace(/&nbsp;/gi, " ")
  .replace(/&amp;/gi, "&").replace(/\s+/g, " ").trim();

// --- Static contrast estimate (v9) ---
// WCAG 2.2 1.4.3 ratio formula applied ONLY to colour pairs declared in
// the static HTML itself (<style> rules + inline style attributes, with
// simple :root-style CSS variable resolution). This is an ESTIMATE, not
// rendered contrast: cascade/specificity/inheritance, external CSS,
// images/gradients behind text, alpha compositing and JS-applied styles
// are not modelled. v17: alpha colours ARE composited, but only over a
// known opaque declared backdrop (same-rule background, or declared
// html/body page background for a translucent background); alpha over an
// unknown backdrop stays skipped/unknown. Modern oklch()/lab()/lch()
// colours (e.g. Tailwind v4 palettes, previously unresolvable = unknown)
// are converted to sRGB with the CSS Color 4 formulas, gamut-clamped.
// No static pairs found = unknown, never a pass; a
// failing static pair is evidence to verify in a rendered audit, and a
// passing static pair is not a conformance claim.
const NAMED_COLORS = { black:"#000000", silver:"#c0c0c0", gray:"#808080", grey:"#808080",
  white:"#ffffff", maroon:"#800000", red:"#ff0000", purple:"#800080", fuchsia:"#ff00ff",
  magenta:"#ff00ff", green:"#008000", lime:"#00ff00", olive:"#808000", yellow:"#ffff00",
  navy:"#000080", blue:"#0000ff", teal:"#008080", aqua:"#00ffff", cyan:"#00ffff",
  orange:"#ffa500", pink:"#ffc0cb", brown:"#a52a2a", gold:"#ffd700", coral:"#ff7f50",
  crimson:"#dc143c", indigo:"#4b0082", ivory:"#fffff0", khaki:"#f0e68c", lavender:"#e6e6fa",
  salmon:"#fa8072", skyblue:"#87ceeb", slateblue:"#6a5acd", slategray:"#708090",
  slategrey:"#708090", steelblue:"#4682b4", tan:"#d2b48c", tomato:"#ff6347",
  turquoise:"#40e0d0", violet:"#ee82ee", darkgray:"#a9a9a9", darkgrey:"#a9a9a9",
  dimgray:"#696969", dimgrey:"#696969", lightgray:"#d3d3d3", lightgrey:"#d3d3d3",
  darkblue:"#00008b", darkgreen:"#006400", darkred:"#8b0000", royalblue:"#4169e1",
  seagreen:"#2e8b57", forestgreen:"#228b22", midnightblue:"#191970", whitesmoke:"#f5f5f5",
  snow:"#fffafa", beige:"#f5f5dc", azure:"#f0ffff", mintcream:"#f5fffa" };
export function parseCssColor(raw, vars = {}, depth = 0) {
  if (raw == null || depth > 5) return null;
  let v = String(raw).trim().toLowerCase().replace(/!important$/, "").trim();
  const varMatch = v.match(/^var\(\s*(--[\w-]+)\s*(?:,([\s\S]*))?\)$/);
  if (varMatch) {
    if (vars[varMatch[1]] != null) return parseCssColor(vars[varMatch[1]], vars, depth + 1);
    return varMatch[2] != null ? parseCssColor(varMatch[2], vars, depth + 1) : null;
  }
  if (NAMED_COLORS[v]) v = NAMED_COLORS[v];
  const hex = v.match(/^#([0-9a-f]{3,8})$/);
  if (hex) {
    let h = hex[1];
    if (h.length === 3 || h.length === 4) h = [...h].map((c) => c + c).join("");
    if (h.length !== 6 && h.length !== 8) return null;
    const r = parseInt(h.slice(0, 2), 16), g = parseInt(h.slice(2, 4), 16),
      b = parseInt(h.slice(4, 6), 16), a = h.length === 8 ? parseInt(h.slice(6, 8), 16) / 255 : 1;
    return { r, g, b, a, css: a >= 0.99 ? `rgb(${r},${g},${b})` : `rgba(${r},${g},${b},${a.toFixed(2)})` };
  }
  const modern = v.match(/^(oklch|lab|lch)\(([^)]*)\)$/);
  if (modern) {
    const parts = modern[2].replace(/\//g, " ").split(/[\s,]+/).filter(Boolean);
    if (parts.length < 3) return null;
    const alpha = parts.length >= 4
      ? (parts[3].endsWith("%") ? parseFloat(parts[3]) / 100 : parseFloat(parts[3])) : 1;
    if (!Number.isFinite(alpha)) return null;
    const pct = (x, scale) => x.endsWith("%") ? parseFloat(x) / 100 * scale : parseFloat(x);
    let lin; // linear sRGB
    if (modern[1] === "oklch") {
      const L = pct(parts[0], 1), C = pct(parts[1], 0.4);
      const H = ((parseFloat(parts[2]) % 360) + 360) % 360 * Math.PI / 180;
      if (![L, C, H].every(Number.isFinite) || C < 0) return null;
      const a = C * Math.cos(H), b = C * Math.sin(H);
      const l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3;
      const m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3;
      const s2 = (L - 0.0894841775 * a - 1.2914855480 * b) ** 3;
      lin = [4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s2,
             -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s2,
             -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s2];
    } else {
      const L = pct(parts[0], 100);
      let a, b;
      if (modern[1] === "lab") { a = pct(parts[1], 125); b = pct(parts[2], 125); }
      else {
        const C = pct(parts[1], 150);
        const H = ((parseFloat(parts[2]) % 360) + 360) % 360 * Math.PI / 180;
        if (!Number.isFinite(C) || C < 0) return null;
        a = C * Math.cos(H); b = C * Math.sin(H);
      }
      if (![L, a, b].every(Number.isFinite)) return null;
      // CIE Lab (D50) -> XYZ D50 -> Bradford -> XYZ D65 -> linear sRGB
      const fy = (L + 16) / 116, fx = fy + a / 500, fz = fy - b / 200;
      const fInv = (t) => t ** 3 > 216 / 24389 ? t ** 3 : (116 * t - 16) / (24389 / 27);
      const [X, Y, Z] = [0.96422 * fInv(fx), L > 24389 / 27 * 216 / 24389 ? fy ** 3 : L / (24389 / 27), 0.82521 * fInv(fz)];
      const X65 = 0.9555766 * X - 0.0230393 * Y + 0.0631636 * Z;
      const Y65 = -0.0282895 * X + 1.0099416 * Y + 0.0210077 * Z;
      const Z65 = 0.0122982 * X - 0.0204830 * Y + 1.3299098 * Z;
      lin = [3.2404542 * X65 - 1.5371385 * Y65 - 0.4985314 * Z65,
             -0.9692660 * X65 + 1.8760108 * Y65 + 0.0415560 * Z65,
             0.0556434 * X65 - 0.2040259 * Y65 + 1.0572252 * Z65];
    }
    if (!lin.every(Number.isFinite)) return null;
    const gam = (c) => Math.round(255 * (c <= 0.0031308 ? 12.92 * c : 1.055 * Math.max(c, 0) ** (1 / 2.4) - 0.055));
    const [r, g, b] = lin.map((c) => Math.min(255, Math.max(0, gam(c))));
    const a2 = Math.min(1, Math.max(0, alpha));
    return { r, g, b, a: a2, css: a2 >= 0.99 ? `rgb(${r},${g},${b})` : `rgba(${r},${g},${b},${a2.toFixed(2)})` };
  }
  const fn = v.match(/^(rgba?|hsla?)\(([^)]*)\)$/);
  if (!fn) return null;
  const parts = fn[2].replace(/\//g, " ").split(/[\s,]+/).filter(Boolean);
  if (parts.length < 3) return null;
  const alpha = parts.length >= 4
    ? (parts[3].endsWith("%") ? parseFloat(parts[3]) / 100 : parseFloat(parts[3])) : 1;
  if (!Number.isFinite(alpha)) return null;
  let r, g, b;
  if (fn[1].startsWith("rgb")) {
    const chan = (x) => x.endsWith("%") ? Math.round(parseFloat(x) * 2.55) : Math.round(parseFloat(x));
    [r, g, b] = parts.slice(0, 3).map(chan);
  } else {
    const hDeg = ((parseFloat(parts[0]) % 360) + 360) % 360;
    const sat = parseFloat(parts[1]) / 100, lig = parseFloat(parts[2]) / 100;
    if (![hDeg, sat, lig].every(Number.isFinite)) return null;
    const c = (1 - Math.abs(2 * lig - 1)) * sat, x = c * (1 - Math.abs(((hDeg / 60) % 2) - 1)),
      m = lig - c / 2, seg = Math.floor(hDeg / 60) % 6;
    const rgb = [[c, x, 0], [x, c, 0], [0, c, x], [0, x, c], [x, 0, c], [c, 0, x]][seg];
    [r, g, b] = rgb.map((n) => Math.round((n + m) * 255));
  }
  if (![r, g, b].every((n) => Number.isFinite(n) && n >= 0 && n <= 255)) return null;
  const a = Math.min(1, Math.max(0, alpha));
  return { r, g, b, a, css: a >= 0.99 ? `rgb(${r},${g},${b})` : `rgba(${r},${g},${b},${a.toFixed(2)})` };
}
const relLuminance = ({ r, g, b }) => {
  const f = (n) => { const c = n / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
};
// v17: source-over compositing of a translucent colour over a KNOWN
// opaque backdrop is exact arithmetic, not a guess. Alpha over an
// unknown/translucent backdrop remains unknown (null), never assumed.
export function compositeOver(fg, bg) {
  const a = typeof fg === "string" ? parseCssColor(fg) : fg;
  const b = typeof bg === "string" ? parseCssColor(bg) : bg;
  if (!a || !b || b.a < 0.99) return null;
  if (a.a >= 0.99) return { ...a, a: 1 };
  const mix = (x, y) => Math.round(a.a * x + (1 - a.a) * y);
  const r = mix(a.r, b.r), g = mix(a.g, b.g), bl = mix(a.b, b.b);
  return { r, g, b: bl, a: 1, css: `rgb(${r},${g},${bl})` };
}
export function contrastRatio(fg, bg) {
  const a0 = typeof fg === "string" ? parseCssColor(fg) : fg;
  const b = typeof bg === "string" ? parseCssColor(bg) : bg;
  if (!a0 || !b || b.a < 0.99) return null; // translucent bg, backdrop unknown
  const a = a0.a < 0.99 ? compositeOver(a0, b) : a0;
  const [hi, lo] = [relLuminance(a), relLuminance(b)].sort((x, y) => y - x);
  return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
}
const parseDecls = (body) => {
  const decls = {};
  for (const part of String(body).split(";")) {
    const i = part.indexOf(":");
    if (i > 0) decls[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  return decls;
};
export function analyzeStaticContrast(html) {
  const entries = [];
  for (const block of String(html).matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)) {
    const css = block[1].replace(/\/\*[\s\S]*?\*\//g, " ");
    for (const rule of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      const selector = rule[1].trim().replace(/\s+/g, " ").slice(0, 80);
      if (!selector || selector.startsWith("@") || /^\d+%$/.test(selector) ||
          /^(from|to)$/i.test(selector)) continue; // at-rules/keyframes are not text pairs
      entries.push({ source: selector, decls: parseDecls(rule[2]) });
    }
  }
  for (const m of String(html).matchAll(/<([a-z][\w-]*)\b[^>]*\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/gi))
    entries.push({ source: `inline <${m[1].toLowerCase()}>`, decls: parseDecls(m[2] ?? m[3] ?? "") });
  const vars = {};
  for (const e of entries)
    for (const [k, v] of Object.entries(e.decls)) if (k.startsWith("--")) vars[k] = v;
  const bgRawOf = (decls) => {
    if (decls["background-color"]) return decls["background-color"];
    const bg = decls.background;
    if (!bg) return null;
    if (/gradient|url\(/i.test(bg)) return "__unresolvable__"; // image/gradient behind text
    const token = bg.match(/#[0-9a-f]{3,8}\b|rgba?\([^)]*\)|hsla?\([^)]*\)|(?:oklch|lab|lch)\([^)]*\)|var\([^)]*\)|\b[a-z]+\b/i);
    return token ? token[0] : "__unresolvable__";
  };
  let pageBg = null, pageFg = null;
  for (const e of entries) {
    if (!/(^|,)\s*(html|body)\s*(,|$)/i.test(e.source)) continue;
    const bg = parseCssColor(bgRawOf(e.decls), vars), fg = parseCssColor(e.decls.color, vars);
    if (bg && bg.a >= 0.99) pageBg = bg;
    if (fg && fg.a >= 0.99) pageFg = fg;
  }
  const pairs = [], seen = new Set();
  let unresolvable = 0, alphaSkipped = 0, unpaired = 0;
  for (const e of entries) {
    const fgRaw = e.decls.color ?? null, bgRaw = bgRawOf(e.decls);
    if (fgRaw == null && bgRaw == null) continue;
    const fg = parseCssColor(fgRaw, vars), bg = parseCssColor(bgRaw, vars);
    let pair = null;
    if (fg && bg) pair = { fg, bg, basis: "same declared rule/inline style" };
    else if (fg && bgRaw == null && pageBg && !/(^|,)\s*(html|body)\s*(,|$)/i.test(e.source))
      pair = { fg, bg: pageBg, basis: "declared colour vs declared page (html/body) background, assumed" };
    else if (bg && fgRaw == null && pageFg && !/(^|,)\s*(html|body)\s*(,|$)/i.test(e.source))
      pair = { fg: pageFg, bg, basis: "declared page (html/body) text colour, assumed, vs declared background" };
    if (!pair) {
      if ((fg && fg.a < 0.99) || (bg && bg.a < 0.99)) alphaSkipped++;
      else if ((fgRaw != null && !fg) || (bgRaw != null && !bg)) unresolvable++;
      else unpaired++;
      continue;
    }
    // v17 compositing: translucent bg over declared opaque page bg, then
    // translucent fg over the (now opaque) bg. No known backdrop = skip.
    let composited = false;
    if (pair.bg.a < 0.99) {
      const overPage = pageBg && !/(^|,)\s*(html|body)\s*(,|$)/i.test(e.source)
        ? compositeOver(pair.bg, pageBg) : null;
      if (!overPage) { alphaSkipped++; continue; }
      pair = { ...pair, bg: overPage,
        basis: `${pair.basis}; translucent background composited over declared page (html/body) background` };
      composited = true;
    }
    if (pair.fg.a < 0.99) {
      pair = { ...pair, fg: compositeOver(pair.fg, pair.bg),
        basis: `${pair.basis}; translucent text colour composited over its background` };
      composited = true;
    }
    pair.composited = composited;
    const key = `${e.source}|${pair.fg.css}|${pair.bg.css}|${pair.basis}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const ratio = contrastRatio(pair.fg, pair.bg);
    pairs.push({ source: e.source, foreground: pair.fg.css, background: pair.bg.css,
      ratio, aaNormalPass: ratio >= 4.5, aaLargePass: ratio >= 3, basis: pair.basis,
      ...(pair.composited ? { composited: true } : {}) });
  }
  pairs.sort((a, b) => a.ratio - b.ratio);
  const failingAaNormal = pairs.filter((x) => !x.aaNormalPass).length;
  return { status: pairs.length ? "static_pairs_estimated" : "no_static_pairs_found",
    renderedContrastChecked: false,
    standard: "WCAG 2.2 1.4.3 ratio formula on declared CSS colours only (static estimate, NOT rendered contrast)",
    pairsChecked: pairs.length, compositedPairs: pairs.filter((x) => x.composited).length,
    failingAaNormal,
    failingAaLarge: pairs.filter((x) => !x.aaLargePass).length,
    worstRatio: pairs.length ? pairs[0].ratio : null,
    pairs: pairs.slice(0, 20),
    skipped: { unresolvable, alphaSkipped, unpaired },
    note: pairs.length
      ? "Estimate from colours declared in static <style>/inline styles only (incl. oklch/lab/lch converted to sRGB, gamut-clamped; translucent colours composited only over a known opaque declared backdrop, labelled per pair); cascade, external CSS, images/gradients and JS styles are not modelled. A failing pair is evidence to check in a rendered audit; a passing static pair is not a WCAG conformance claim."
      : "No resolvable declared colour pairs in static <style>/inline styles — contrast is UNKNOWN here, not a pass. Rendered contrast still needs a browser audit (e.g. axe-core)." };
}

export function analyzeAccessibility(html) {
  const imgs = [...html.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  const imgsMissingAlt = imgs.filter((t) => attrOf(t, "alt") === null).length;
  const imgsEmptyAlt = imgs.filter((t) => attrOf(t, "alt") === "").length;
  const langVal = html.match(/<html\b[^>]*>/i)?.[0] ? attrOf(html.match(/<html\b[^>]*>/i)[0], "lang") : null;
  const langOk = Boolean(langVal && /^[a-z]{2,3}(-[a-z0-9]{2,8})*$/i.test(langVal.trim()));
  const headings = [...html.matchAll(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi)]
    .map((m) => ({ level: Number(m[1]), text: textOf(m[2]) }));
  let prev = 0, skips = 0;
  for (const h of headings) { if (prev && h.level > prev + 1) skips++; prev = h.level; }
  const emptyHeadings = headings.filter((h) => !h.text).length;
  const labelFors = new Set([...html.matchAll(/<label\b[^>]*>/gi)]
    .map((m) => attrOf(m[0], "for")).filter(Boolean));
  const labelSpans = [...html.matchAll(/<label\b[^>]*>[\s\S]*?<\/label>/gi)]
    .map((m) => [m.index, m.index + m[0].length]);
  const ids = new Set([...html.matchAll(/\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/gi)].map((m) => m[1] || m[2]));
  const fields = [];
  for (const m of html.matchAll(/<(input|select|textarea)\b[^>]*>/gi)) {
    const tag = m[0], kind = m[1].toLowerCase();
    const type = (attrOf(tag, "type") || (kind === "input" ? "text" : kind)).toLowerCase();
    if (kind === "input" && ["hidden", "submit", "button", "reset", "image"].includes(type)) continue;
    const id = attrOf(tag, "id");
    const labelledBy = (attrOf(tag, "aria-labelledby") || "").split(/\s+/).filter(Boolean);
    const labelled = Boolean((id && labelFors.has(id)) ||
      labelSpans.some(([a, b]) => m.index > a && m.index < b) ||
      (attrOf(tag, "aria-label") || "").trim() ||
      (labelledBy.length && labelledBy.every((x) => ids.has(x))) ||
      (attrOf(tag, "title") || "").trim());
    fields.push({ kind, type, labelled, placeholderOnly: !labelled && Boolean((attrOf(tag, "placeholder") || "").trim()) });
  }
  const unlabelled = fields.filter((f) => !f.labelled).length;
  const placeholderOnly = fields.filter((f) => f.placeholderOnly).length;
  const vague = new Set(["click here", "here", "read more", "more", "link", "this", "go", "details"]);
  const links = [...html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)]
    .filter((m) => attrOf(`<a${m[1]}>`, "href") !== null)
    .map((m) => {
      const imgAlt = m[2].match(/<img\b[^>]*>/i) ? attrOf(m[2].match(/<img\b[^>]*>/i)[0], "alt") : null;
      const name = textOf(m[2]) || (attrOf(`<a${m[1]}>`, "aria-label") || "").trim() ||
        (imgAlt || "").trim() || (attrOf(`<a${m[1]}>`, "title") || "").trim();
      return { name, bad: !name || vague.has(name.toLowerCase()) };
    });
  const badLinks = links.filter((l) => l.bad).length;
  const buttons = [...html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)]
    .map((m) => textOf(m[2]) || (attrOf(`<button${m[1]}>`, "aria-label") || "").trim() ||
      (attrOf(`<button${m[1]}>`, "title") || "").trim());
  const unnamedButtons = buttons.filter((b) => !b).length;
  const checks = [
    { id: "img_alt", wcag: "1.1.1 Non-text Content (A)", pass: imgsMissingAlt === 0,
      detail: `${imgsMissingAlt}/${imgs.length} images missing alt attribute (${imgsEmptyAlt} empty alt = decorative, allowed)` },
    { id: "lang", wcag: "3.1.1 Language of Page (A)", pass: langOk,
      detail: langOk ? `html lang="${langVal}"` : langVal ? `html lang="${langVal}" is not a valid language tag` : "missing html lang" },
    { id: "heading_order", wcag: "1.3.1 Info and Relationships (A), 2.4.6 Headings and Labels (AA)",
      pass: skips === 0 && emptyHeadings === 0,
      detail: headings.length ? `outline ${headings.map((h) => "h" + h.level).join(">")}; ${skips} skipped level(s), ${emptyHeadings} empty heading(s)` : "no headings found" },
    { id: "form_labels", wcag: "1.3.1 (A), 3.3.2 Labels or Instructions (A), 4.1.2 Name Role Value (A)",
      pass: unlabelled === 0,
      detail: `${unlabelled}/${fields.length} form fields without a programmatic label${placeholderOnly ? ` (${placeholderOnly} placeholder-only, which is not a label)` : ""}` },
    { id: "link_text", wcag: "2.4.4 Link Purpose (In Context) (A)", pass: badLinks === 0,
      detail: `${badLinks}/${links.length} links with empty or vague text (e.g. "click here")` },
    { id: "button_name", wcag: "4.1.2 Name Role Value (A)", pass: unnamedButtons === 0,
      detail: `${unnamedButtons}/${buttons.length} buttons without an accessible name` },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { standard: "WCAG 2.2 static-HTML subset (not a conformance claim)",
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`, checks,
    scoring: scoringEvidence(checks),
    contrastStatic: analyzeStaticContrast(html),
    notChecked: [
      "1.4.3 Contrast (Minimum) rendered — only a static declared-colour estimate (contrastStatic); rendered computed colours/cascade/images NOT checked",
      "2.1.1 Keyboard / 2.4.7 Focus Visible / 2.4.3 Focus Order — needs rendered page + keyboard",
      "1.4.10 Reflow / 1.4.4 Resize Text — needs rendered layout at zoom/narrow width",
      "JavaScript-rendered DOM, ARIA widget behaviour and screen-reader output — not seen in static HTML",
    ],
    note: "Static HTML only, no rendered browser. A pass here does not mean WCAG conformant; contrastStatic is a declared-colour estimate only, and rendered contrast/keyboard checks still need a rendered audit (e.g. axe-core in a browser)." };
}

// --- Canonical + hreflang consistency (v13) ---
// Presence-only canonical check upgraded to consistency evidence from the
// same static HTML (no extra fetch, score formula unchanged): multiple
// canonicals, relative/cross-host/non-self/http/query canonical, and
// hreflang set shape (valid codes, duplicates, x-default, self-reference).
// Reciprocal/return hreflang tags live on OTHER pages and are NOT checked.
export function analyzeCanonicalHreflang(html, finalUrl) {
  const links = [...String(html).matchAll(/<link\b[^>]*>/gi)].map((m) => m[0]);
  const relTokens = (tag) => (attrOf(tag, "rel") || "").toLowerCase().split(/\s+/).filter(Boolean);
  const hrefOf = (tag) => { const h = attrOf(tag, "href"); return h == null ? null : h.replace(/&amp;/gi, "&").trim(); };
  let page = null; try { page = new URL(finalUrl); } catch {}
  const norm = (u) => u.origin + (u.pathname.replace(/\/+$/, "") || "/");
  const resolve = (href) => { try { return new URL(href, finalUrl); } catch { return null; } };
  const issues = [], fixes = [];
  const canonTags = links.filter((t) => relTokens(t).includes("canonical"));
  const canonHref = canonTags.length ? hrefOf(canonTags[0]) : null;
  const canonUrl = canonHref ? resolve(canonHref) : null;
  const canonical = { present: canonTags.length > 0, count: canonTags.length,
    href: canonHref, resolvedUrl: canonUrl?.href ?? null,
    absolute: Boolean(canonHref && /^https?:\/\//i.test(canonHref)),
    selfReferencing: Boolean(canonUrl && page && norm(canonUrl) === norm(page) && !canonUrl.search && !canonUrl.hash),
    crossHost: Boolean(canonUrl && page && canonUrl.hostname !== page.hostname) };
  if (!canonical.present) { issues.push("no canonical link"); fixes.push('Add <link rel="canonical" href="https://.../this-page">.'); }
  if (canonical.count > 1) { issues.push(`${canonical.count} canonical links — search engines may ignore all of them`); fixes.push("Keep exactly one rel=canonical link per page."); }
  if (canonical.present && !canonHref) { issues.push("canonical link has no href"); fixes.push("Give the canonical link an absolute href URL."); }
  else if (canonical.present && !canonUrl) { issues.push(`canonical href is not a parseable URL: ${canonHref}`); fixes.push("Fix the canonical href to a valid absolute URL."); }
  if (canonUrl && !canonical.absolute) { issues.push(`canonical href is relative (${canonHref})`); fixes.push("Use an absolute canonical URL (https://host/path), not a relative href."); }
  if (canonUrl && page && page.protocol === "https:" && canonUrl.protocol === "http:") { issues.push("canonical points to http:// while the page is https://"); fixes.push("Point the canonical at the https:// version of the page."); }
  if (canonUrl && (canonUrl.search || canonUrl.hash)) { issues.push(`canonical URL carries ${canonUrl.search ? "a query string" : "a fragment"} (${canonUrl.href})`); fixes.push("Remove query/fragment from the canonical URL."); }
  if (canonical.crossHost) { issues.push(`canonical points to a different host (${canonUrl.hostname}) — this page may be deindexed in favour of that URL; verify it is intentional`); fixes.push("If not intentional syndication, point the canonical at this host's own URL."); }
  else if (canonUrl && page && !canonical.selfReferencing && !canonUrl.search && !canonUrl.hash) { issues.push(`canonical is not self-referencing (${canonUrl.href} vs page ${page.href}) — verify intentional`); fixes.push("If this page should index itself, make the canonical self-referencing."); }
  const altTags = links.filter((t) => relTokens(t).includes("alternate") && attrOf(t, "hreflang") != null);
  const validCode = (c) => c.toLowerCase() === "x-default" ||
    /^[a-z]{2,3}(-[a-z]{4})?(-([a-z]{2}|[0-9]{3}))?$/i.test(c);
  const alternates = altTags.slice(0, 50).map((t) => {
    const hreflang = (attrOf(t, "hreflang") || "").trim(), href = hrefOf(t);
    const u = href ? resolve(href) : null;
    return { hreflang, href, resolvedUrl: u?.href ?? null,
      absolute: Boolean(href && /^https?:\/\//i.test(href)), valid: validCode(hreflang) };
  });
  const seen = new Map();
  for (const a of alternates) seen.set(a.hreflang.toLowerCase(), (seen.get(a.hreflang.toLowerCase()) || 0) + 1);
  const duplicates = [...seen].filter(([, n]) => n > 1).map(([c]) => c);
  const invalid = alternates.filter((a) => !a.valid).map((a) => a.hreflang);
  const hreflang = { present: alternates.length > 0, count: altTags.length,
    languages: [...new Set(alternates.map((a) => a.hreflang))],
    xDefault: alternates.some((a) => a.hreflang.toLowerCase() === "x-default"),
    selfReferencing: Boolean(page && alternates.some((a) => a.resolvedUrl && norm(new URL(a.resolvedUrl)) === norm(page))),
    duplicates, invalid, alternates };
  if (hreflang.present) {
    if (invalid.length) { issues.push(`invalid hreflang code(s): ${invalid.join(", ")} (use e.g. en, en-IN, zh-Hant-TW, x-default)`); fixes.push("Fix hreflang codes to valid language[-script][-region] tags; underscores are invalid."); }
    if (duplicates.length) { issues.push(`duplicate hreflang code(s): ${duplicates.join(", ")}`); fixes.push("Keep one alternate link per hreflang code."); }
    if (!hreflang.xDefault) { issues.push("hreflang set has no x-default alternate"); fixes.push("Add <link rel=\"alternate\" hreflang=\"x-default\" href=\"...\"> for unmatched languages."); }
    if (!hreflang.selfReferencing) { issues.push("hreflang set has no self-referencing alternate for this page URL"); fixes.push("Include this page itself in the hreflang set (self-referencing alternate)."); }
    const rel = alternates.filter((a) => a.href && !a.absolute).length;
    if (rel) { issues.push(`${rel} hreflang alternate(s) use relative hrefs`); fixes.push("Use absolute URLs in hreflang alternate links."); }
    const noHref = alternates.filter((a) => !a.href).length;
    if (noHref) { issues.push(`${noHref} hreflang alternate(s) have no href`); fixes.push("Give every hreflang alternate an absolute href."); }
  }
  return { canonical, hreflang, issues, fixes,
    notChecked: ["hreflang reciprocal/return tags on the alternate pages (not fetched)",
      "canonical target HTTP status/indexability (target page not fetched)"] };
}


// --- JSON-LD structured-data validity (v14) ---
// Presence-only json_ld check upgraded: a block must parse as JSON and
// carry at least one @type entity to pass ({} / broken JSON previously
// passed — a false pass). Same static HTML, no extra fetch, check count
// and score formula unchanged. Rich-result eligibility, microdata/RDFa
// and JS-injected JSON-LD are NOT checked and never claimed; absent
// JSON-LD is worded as such, never "no structured data".
export function analyzeStructuredData(html) {
  const blocks = [...String(html).matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)]
    .filter((m) => { const t = (attrOf(m[1], "type") || "").toLowerCase().trim();
      return t === "application/ld+json" || t.startsWith("application/ld+json;"); })
    .map((m) => m[2]);
  const issues = [], fixes = [], parseErrors = [], types = new Set(), contexts = new Set();
  let validBlocks = 0, invalidBlocks = 0, emptyBlocks = 0, entityCount = 0;
  let hasContext = false, schemaOrgContext = false, hasGraph = false;
  const visit = (node, depth) => {
    if (!node || typeof node !== "object" || depth > 6 || entityCount >= 100) return;
    if (Array.isArray(node)) { for (const v of node) visit(v, depth + 1); return; }
    const ctx = node["@context"];
    if (ctx != null) {
      hasContext = true;
      const vals = Array.isArray(ctx) ? ctx : [ctx];
      for (const v of vals) {
        const strs = typeof v === "string" ? [v]
          : (v && typeof v === "object" ? Object.values(v).filter((x) => typeof x === "string") : []);
        for (const x of strs) { contexts.add(x.slice(0, 120)); if (/schema\.org/i.test(x)) schemaOrgContext = true; }
      }
    }
    if (Array.isArray(node["@graph"])) hasGraph = true;
    const t = node["@type"], ts = Array.isArray(t) ? t : (t ? [t] : []);
    const clean = ts.filter((x) => typeof x === "string" && x.trim()).map((x) => x.trim().slice(0, 80));
    if (clean.length) { entityCount++; for (const x of clean) types.add(x); }
    for (const [k, v] of Object.entries(node))
      if (k !== "@context" && v && typeof v === "object") visit(v, depth + 1);
  };
  const analyzed = blocks.slice(0, 20);
  for (const raw of analyzed) {
    const text = raw.trim().replace(/^<!--/, "").replace(/-->$/, "")
      .replace(/^<!\[CDATA\[/, "").replace(/\]\]>$/, "").trim();
    if (!text) { emptyBlocks++; continue; }
    try { const parsed = JSON.parse(text); validBlocks++; visit(parsed, 0); }
    catch (e) { invalidBlocks++; if (parseErrors.length < 5) parseErrors.push(String(e.message || e).slice(0, 120)); }
  }
  const norm = analyzed.map((b) => b.trim()).filter(Boolean);
  const duplicates = norm.length - new Set(norm).size;
  if (!blocks.length) { issues.push("no JSON-LD block in static HTML (microdata/RDFa/JS-injected not checked)");
    fixes.push('Add <script type="application/ld+json"> with @context https://schema.org and an @type (e.g. WebSite/Organization).'); }
  if (emptyBlocks) { issues.push(`${emptyBlocks} empty JSON-LD block(s)`);
    fixes.push("Remove or fill empty application/ld+json script blocks."); }
  if (invalidBlocks) { issues.push(`${invalidBlocks} JSON-LD block(s) are invalid JSON — parsers/search ignore them (${parseErrors[0] || "parse error"})`);
    fixes.push("Fix JSON-LD syntax (valid JSON: quoted keys, no trailing commas/comments) and re-validate."); }
  if (validBlocks && !types.size) { issues.push("JSON-LD parses but has no @type entity (e.g. {}) — not usable structured data");
    fixes.push("Give the JSON-LD an @type entity, e.g. {\"@context\":\"https://schema.org\",\"@type\":\"WebSite\",\"name\":\"...\",\"url\":\"...\"}"); }
  if (types.size && !hasContext) { issues.push("JSON-LD entities have no @context — verify the vocabulary is intended");
    fixes.push('Add "@context":"https://schema.org" to the JSON-LD block.'); }
  else if (hasContext && !schemaOrgContext) { issues.push(`JSON-LD @context is not schema.org (${[...contexts].join(", ") || "object context"}) — verify intentional vocabulary`);
    fixes.push("Use https://schema.org as @context unless another vocabulary is intentional."); }
  if (duplicates > 0) { issues.push(`${duplicates} duplicate identical JSON-LD block(s) — verify intentional`);
    fixes.push("Remove duplicate identical JSON-LD blocks; keep one block per entity set."); }
  if (blocks.length > analyzed.length) issues.push(`only first ${analyzed.length}/${blocks.length} JSON-LD blocks analyzed (cap) — counts are a floor`);
  return { present: blocks.length > 0, blockCount: blocks.length, analyzedBlocks: analyzed.length,
    validBlocks, invalidBlocks, emptyBlocks, entityCount, types: [...types].slice(0, 50),
    hasContext, schemaOrgContext, contexts: [...contexts].slice(0, 10), hasGraph,
    parseErrors, issues, fixes,
    notChecked: ["rich-result eligibility / search-engine structured-data validation (not run)",
      "microdata/RDFa and JS-injected JSON-LD (static HTML only)",
      "per-type required-property completeness (types reported, not validated against schema.org)"] };
}


// --- Meta-robots / X-Robots-Tag indexability (v16) ---
// A page could score high on every SEO/meta check while carrying
// <meta name="robots" content="noindex"> (or an X-Robots-Tag: noindex
// header) and be invisible to search — previously never reported.
// Same static HTML + already-fetched headers, no extra fetch, check
// count/score formula unchanged (noindex is often intentional, so it
// is surfaced as evidence + fix, not auto-failed). robots.txt crawl
// blocking is the separate /check/robots route; JS-injected meta and
// canonical-target indexability are notChecked, never claimed.
export function analyzeIndexability(html, headers = {}) {
  const tags = [...String(html).matchAll(/<meta\b[^>]*>/gi)].map((m) => m[0])
    .map((t) => ({ name: (attrOf(t, "name") || "").toLowerCase().trim(),
      content: (attrOf(t, "content") || "").trim() }))
    .filter((t) => ["robots", "googlebot", "bingbot"].includes(t.name));
  const parse = (content) => content.toLowerCase().split(",")
    .map((d) => d.trim()).filter(Boolean).slice(0, 20);
  const metaRobots = tags.slice(0, 10).map((t) => ({ name: t.name,
    content: t.content.slice(0, 200), directives: parse(t.content) }));
  const xRobotsTagRaw = headers?.["x-robots-tag"] ?? headers?.["X-Robots-Tag"] ?? null;
  // X-Robots-Tag may carry bot-prefixed rules: "googlebot: noindex, nofollow"
  const headerGeneric = [], headerBot = [];
  if (xRobotsTagRaw) for (const entry of parse(String(xRobotsTagRaw))) {
    const m = entry.match(/^([a-z][a-z0-9_-]*):\s*(.+)$/);
    if (m && !["unavailable_after", "max-snippet", "max-image-preview", "max-video-preview"].includes(m[1]))
      headerBot.push({ bot: m[1], directives: [m[2].trim()],
        noindex: ["noindex", "none"].includes(m[2].trim()) });
    else headerGeneric.push(entry);
  }
  const xRobotsTag = xRobotsTagRaw ? { content: String(xRobotsTagRaw).slice(0, 200),
    directives: [...headerGeneric, ...headerBot.flatMap((b) => b.directives)] } : null;
  const generic = [...metaRobots.filter((t) => t.name === "robots").flatMap((t) => t.directives),
    ...headerGeneric];
  const botSpecific = [...metaRobots.filter((t) => t.name !== "robots")
    .map((t) => ({ bot: t.name, directives: t.directives,
      noindex: t.directives.includes("noindex") || t.directives.includes("none") })),
    ...headerBot];
  const noindex = generic.includes("noindex") || generic.includes("none");
  const nofollow = generic.includes("nofollow") || generic.includes("none");
  const issues = [], fixes = [];
  if (noindex) { issues.push("noindex directive present (meta robots and/or X-Robots-Tag) — search engines should not index this page; verify intentional");
    fixes.push('If this page should rank, remove "noindex"/"none" from the meta robots tag and any X-Robots-Tag response header; keep it only for intentionally private/thin pages.'); }
  if (nofollow && !noindex) { issues.push("nofollow directive present — crawlers should not follow links on this page; verify intentional");
    fixes.push('Remove "nofollow" from meta robots / X-Robots-Tag unless link-following must be blocked.'); }
  for (const b of botSpecific) if (b.noindex && !noindex) {
    issues.push(`${b.bot}-specific noindex — page is excluded for ${b.bot} only; verify intentional`);
    fixes.push(`Remove the ${b.bot} meta noindex if this page should index in that engine.`); }
  if ((generic.includes("index") && noindex) || (generic.includes("follow") && nofollow)) {
    issues.push("conflicting robots directives (index/noindex or follow/nofollow together) — the most restrictive wins");
    fixes.push("Keep one consistent robots directive set; remove the conflicting index/follow tokens."); }
  const dupes = metaRobots.filter((t) => t.name === "robots").length;
  if (dupes > 1) { issues.push(`${dupes} meta name="robots" tags — directives combine, most restrictive wins`);
    fixes.push('Keep exactly one <meta name="robots"> tag per page.'); }
  return { present: metaRobots.length > 0 || Boolean(xRobotsTag),
    verdict: noindex ? "noindex" : (botSpecific.some((b) => b.noindex) ? "bot_specific_noindex" : "indexable_by_meta"),
    indexableByMeta: !noindex, noindex, nofollow,
    directives: [...new Set(generic)], metaRobots, xRobotsTag, botSpecific,
    issues, fixes,
    notChecked: ["robots.txt crawl blocking (separate /check/robots check)",
      "JS-injected meta robots (static HTML only)",
      "canonical target indexability (target page not fetched)",
      "search-engine index status (no Search Console/Bing data)"] };
}

export function analyzeHtml(html, finalUrl, status, ms, headers) {
  const get = (re) => (html.match(re)?.[1] ?? "").trim();
  const title = get(/<title[^>]*>([^<]*)<\/title>/i);
  const metaDesc = get(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) ||
    get(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);
  const viewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const h1s = [...html.matchAll(/<h1[\s>]/gi)].length;
  const a11y = analyzeAccessibility(html);
  const a11yById = Object.fromEntries(a11y.checks.map((c) => [c.id, c]));
  const checks = [
    { id: "https", pass: finalUrl.startsWith("https://"), detail: finalUrl.split("/")[0] },
    { id: "status_200", pass: status === 200, detail: `HTTP ${status}` },
    { id: "title", pass: title.length >= 10 && title.length <= 70, detail: `${title.length} chars: ${title.slice(0, 80)}` },
    { id: "meta_description", pass: metaDesc.length >= 50 && metaDesc.length <= 170, detail: `${metaDesc.length} chars` },
    { id: "viewport_mobile", pass: viewport, detail: viewport ? "present" : "missing — mobile layout risk" },
    { id: "single_h1", pass: h1s === 1, detail: `${h1s} h1 tags` },
    { id: "img_alt", pass: a11yById.img_alt.pass, detail: a11yById.img_alt.detail },
    { id: "fast_first_byte", pass: ms < 2000, detail: `${ms}ms to fetch` },
    { id: "compression_or_cache", pass: Boolean(headers["content-encoding"] || headers["cache-control"]),
      detail: headers["content-encoding"] || headers["cache-control"] || "neither header seen" },
  ];
  const lang=a11yById.lang.pass;
  const charset=/<meta[^>]+charset=/i.test(html);
  const canonicalHreflang=analyzeCanonicalHreflang(html, finalUrl);
  const canonical=canonicalHreflang.canonical.present;
  const og=/property=["']og:(title|image)["']/i.test(html);
  const structuredData=analyzeStructuredData(html);
  const indexability=analyzeIndexability(html, headers);
  const jsonld=structuredData.validBlocks>0&&structuredData.types.length>0;
  const h2s=[...html.matchAll(/<h2[\s>]/gi)].length;
  const links=[...html.matchAll(/<a\b[^>]*href=/gi)].length;

  checks.push(
    {id:"lang",pass:lang,detail:a11yById.lang.detail},
    {id:"charset",pass:charset,detail:charset?"charset declared":"missing charset"},
    {id:"canonical",pass:canonical,detail:canonical?`canonical ${canonicalHreflang.canonical.resolvedUrl || canonicalHreflang.canonical.href || "(no href)"} selfReferencing=${canonicalHreflang.canonical.selfReferencing} count=${canonicalHreflang.canonical.count}`:"missing canonical"},
    {id:"open_graph",pass:og,detail:og?"og tags present":"missing og:title/og:image"},
    {id:"json_ld",pass:jsonld,detail:jsonld?`valid JSON-LD: ${structuredData.types.join(",")} (${structuredData.validBlocks}/${structuredData.blockCount} block(s) parse)`:(structuredData.present?`JSON-LD present but unusable: ${structuredData.issues.join("; ")}`:"no JSON-LD block in static HTML")},
    {id:"heading_structure",pass:h2s>0,detail:`${h2s} h2 tags`},
    {id:"links_present",pass:links>=3,detail:`${links} links`},
    {id:"form_labels",pass:a11yById.form_labels.pass,detail:a11yById.form_labels.detail},
    {id:"heading_order",pass:a11yById.heading_order.pass,detail:a11yById.heading_order.detail},
    {id:"link_text",pass:a11yById.link_text.pass,detail:a11yById.link_text.detail},
    {id:"button_name",pass:a11yById.button_name.pass,detail:a11yById.button_name.detail},
  );
  const passed = checks.filter((c) => c.pass).length;
  return {
    url: finalUrl, status, fetchMs: ms, htmlBytes: Buffer.byteLength(html),
    title, accessibility: a11y, canonicalHreflang, structuredData, indexability, score: Math.round((passed / checks.length) * 100),
    passed: `${passed}/${checks.length}`, checks, scoring: scoringEvidence(checks),
    fixes: checks.filter((c) => !c.pass).map((c) => c.id),
    fixDetails: fixDetailsFor(checks),
    quickFixes: fixDetailsFor(checks).map((f) => ({ fix: f.fix, id: f.id })),
    markdown: `# Website audit: ${finalUrl}\n\nScore ${Math.round((passed / checks.length) * 100)}/100 (${passed}/${checks.length} checks passed).\n\n## Accessibility (WCAG static subset ${a11y.score}/100)\n${a11y.checks.map((c) => `- ${c.pass ? "PASS" : "FAIL"} ${c.id} (${c.wcag}): ${c.detail}`).join("\n")}\nStatic contrast estimate (declared CSS colours only, NOT rendered): ${a11y.contrastStatic.pairsChecked ? `${a11y.contrastStatic.pairsChecked} pair(s), ${a11y.contrastStatic.failingAaNormal} below AA normal 4.5:1, worst ${a11y.contrastStatic.worstRatio}:1` : "no static pairs found — contrast unknown, not a pass"}.\n\nNot checked (needs rendered page): ${a11y.notChecked.join("; ")}.\nIndexability: ${indexability.verdict}${indexability.issues.length ? ` — ${indexability.issues.join("; ")}` : " (no noindex/nofollow meta or X-Robots-Tag seen)"}.\n\n## Fixes\n${[...fixDetailsFor(checks).map((f) => f.fix), ...indexability.fixes].map((f) => `- ${f}`).join("\n") || "- None"}\n`,
  };
}

async function fetchCapped(u, validate = assertPublicUrl) {
  let current = u;
  const redirectChain = [];
  for (let hop = 0; hop <= 3; hop++) {
    const t0 = Date.now();
    const res = await fetch(current, {
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
      headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; x402 paid API)" },
    });
    const ms = Date.now() - t0;
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location")) {
      await res.body?.cancel().catch(() => {});
      if (hop === 3) throw new Error("too many redirects (max 3)");
      const next = await validate(new URL(res.headers.get("location"), current).href);
      redirectChain.push({ from: current.href, status: res.status, to: next.href });
      current = next;
      continue;
    }
    const cap = 512 * 1024;
    const chunks = []; let total = 0, truncated = false;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > cap) { chunks.push(value.subarray(0, value.length - (total - cap))); truncated = true; await reader.cancel().catch(() => {}); break; }
        chunks.push(value);
      }
    }
    const text = Buffer.concat(chunks).toString("utf8");
    return { text, finalUrl: current.href, status: res.status, ms, truncated,
      redirectChain, redirectHops: redirectChain.length,
      headers: Object.fromEntries(res.headers.entries()) };
  }
  throw new Error("too many redirects (max 3)");
}
export { fetchCapped as _fetchCappedForTests };


// --- Sitemap + security.txt depth (v12) ---
// v11 only probed present/bytes for agent files. Lane sellers grade the
// contents; these pure analyzers parse what was already fetched (same
// capped probe, no extra requests) and never change agentFileScore.
export function analyzeSitemap(text, status, finalUrl, now = Date.now()) {
  const present = status === 200 && /<loc>/i.test(text || "");
  if (!present) return { present: false, status, kind: null, urlCount: 0,
    lastmodNewest: null, lastmodAgeDays: null, sameHostRatio: null,
    issues: ["no parseable /sitemap.xml (HTTP " + status + ")"],
    fixes: ["Publish /sitemap.xml (urlset or sitemapindex) listing canonical pages with <lastmod>."] };
  const kind = /<sitemapindex[\s>]/i.test(text) ? "sitemapindex"
    : /<urlset[\s>]/i.test(text) ? "urlset" : "unknown";
  const locs = [...text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]).slice(0, 5000);
  const host = (() => { try { return new URL(finalUrl).hostname; } catch { return null; } })();
  let sameHost = 0, parseable = 0;
  for (const l of locs) { try { parseable++; if (new URL(l).hostname === host) sameHost++; } catch {} }
  const lastmods = [...text.matchAll(/<lastmod>\s*([^<\s]+)\s*<\/lastmod>/gi)]
    .map((m) => Date.parse(m[1])).filter((t) => !Number.isNaN(t));
  const newest = lastmods.length ? Math.max(...lastmods) : null;
  const ageDays = newest ? Math.max(0, Math.floor((now - newest) / 86400000)) : null;
  const issues = [], fixes = [];
  if (kind === "unknown") { issues.push("XML has <loc> but no <urlset>/<sitemapindex> root"); fixes.push("Use a standard <urlset> (or <sitemapindex>) root element in /sitemap.xml."); }
  if (!lastmods.length) { issues.push("no <lastmod> dates"); fixes.push("Add <lastmod> to sitemap entries so crawlers/agents can judge freshness."); }
  else if (ageDays > 365) { issues.push(`newest <lastmod> is ${ageDays} days old — sitemap looks stale`); fixes.push("Refresh /sitemap.xml <lastmod> dates; newest entry is over a year old."); }
  if (parseable && sameHost / parseable < 0.9) { issues.push(`only ${sameHost}/${parseable} sitemap URLs are on this host`); fixes.push("Sitemap should list this host's canonical URLs, not other hosts."); }
  if (locs.length >= 5000) issues.push("urlCount capped at 5000 counted entries (probe body cap) — count is a floor");
  return { present: true, status, kind, urlCount: locs.length,
    lastmodNewest: newest ? new Date(newest).toISOString() : null,
    lastmodAgeDays: ageDays,
    sameHostRatio: parseable ? Math.round((sameHost / parseable) * 100) / 100 : null,
    issues, fixes };
}
export function analyzeSecurityTxt(text, status, finalUrl, now = Date.now()) {
  const present = status === 200 && /^\s*contact\s*:/im.test(text || "");
  if (!present) return { present: false, status, contact: [], expires: null,
    expiresValid: false, expired: null, canonical: null, policy: null,
    preferredLanguages: null, issues: ["no RFC 9116 security.txt with a Contact field (HTTP " + status + ")"],
    fixes: ["Publish /.well-known/security.txt with Contact: mailto:..., Expires: <ISO date <1y> and Canonical: fields (RFC 9116)."] };
  const field = (name) => [...text.matchAll(new RegExp("^\\s*" + name + "\\s*:\\s*(.+)$", "gim"))]
    .map((m) => m[1].trim());
  const contact = field("Contact"), expiresRaw = field("Expires")[0] || null;
  const expT = expiresRaw ? Date.parse(expiresRaw) : NaN;
  const expiresValid = !Number.isNaN(expT);
  const expired = expiresValid ? expT < now : null;
  const issues = [], fixes = [];
  if (!expiresRaw) { issues.push("Expires field missing (required by RFC 9116)"); fixes.push("Add Expires: <ISO 8601 date within 1 year> to security.txt."); }
  else if (!expiresValid) { issues.push(`Expires value not a parseable date: ${expiresRaw}`); fixes.push("Fix security.txt Expires to an ISO 8601 date, e.g. 2027-01-01T00:00:00.000Z."); }
  else if (expired) { issues.push(`security.txt expired ${expiresRaw}`); fixes.push("Renew security.txt: Expires is in the past; set a new date within 1 year."); }
  else if (expT - now > 366 * 86400000) issues.push("Expires is over 1 year out (RFC 9116 recommends <1 year)");
  if (!field("Canonical").length) { issues.push("Canonical field missing"); fixes.push("Add Canonical: https://<host>/.well-known/security.txt to security.txt."); }
  return { present: true, status, contact, expires: expiresValid ? new Date(expT).toISOString() : expiresRaw,
    expiresValid, expired, canonical: field("Canonical")[0] || null,
    policy: field("Policy")[0] || null,
    preferredLanguages: field("Preferred-Languages")[0] || null, issues, fixes };
}

export async function auditUrl(raw) {
  const u = await assertPublicUrl(raw);
  const f = await fetchCapped(u);
  const page = analyzeHtml(f.text, f.finalUrl, f.status, f.ms, f.headers);
  const origin = new URL(f.finalUrl).origin;
  const probe = async (path) => { try { const x = await fetchCapped(await assertPublicUrl(new URL(path, origin).href));
    return { present: x.status===200 && x.text.trim().length>0 && !/^\s*</.test(x.text) || (x.status===200 && path.endsWith(".xml")), status:x.status, bytes:Buffer.byteLength(x.text), text:x.text };
  } catch { return { present:false, status:0, bytes:0, text:"" }; } };
  const probed = await Promise.all(
    ["/llms.txt","/robots.txt","/AGENTS.md","/.well-known/security.txt","/openapi.json","/sitemap.xml","/.well-known/mcp.json"].map(probe));
  const [llmsTxt,robotsTxt,agentsMd,securityTxt,openapi,sitemap,mcpCard] = probed;
  // v12 depth: parse sitemap/security.txt contents already fetched.
  const agentFileDetails = {
    sitemap: analyzeSitemap(sitemap.text, sitemap.status, f.finalUrl),
    securityTxt: analyzeSecurityTxt(securityTxt.text, securityTxt.status, f.finalUrl) };
  const strip = ({ text, ...rest }) => rest;
  const agentFiles={llmsTxt:strip(llmsTxt),robotsTxt:strip(robotsTxt),agentsMd:strip(agentsMd),
    securityTxt:strip(securityTxt),openapi:strip(openapi),sitemap:strip(sitemap),mcpCard:strip(mcpCard)};
  const headers=analyzeHeaders(f.headers,f.finalUrl,f.status);
  const agentFileScore=Math.round(Object.values(agentFiles).filter(x=>x.present).length/7*100);
  const score=Math.round(page.score*0.6+headers.score*0.25+agentFileScore*0.15);
  const grade=gradeFor(score);
  const quickFixes=[...(page.fixDetails||[]).map(d=>({id:d.id,fix:d.fix,evidence:d.detail||""})),
    ...headers.fixes.map(fx=>({id:"header",fix:fx,evidence:"response headers"})),
    ...Object.entries(agentFiles).filter(([,v])=>!v.present).map(([k])=>({id:k,fix:`Publish ${k} for agent discovery/trust`,evidence:"not found"})),
    ...(agentFileDetails.sitemap.present ? agentFileDetails.sitemap.fixes.map((fx)=>({id:"sitemap_depth",fix:fx,evidence:agentFileDetails.sitemap.issues.join("; ")})) : []),
    ...(agentFileDetails.securityTxt.present ? agentFileDetails.securityTxt.fixes.map((fx)=>({id:"security_txt_depth",fix:fx,evidence:agentFileDetails.securityTxt.issues.join("; ")})) : []),
    ...page.canonicalHreflang.fixes.filter((fx)=>!page.fixDetails.some((d)=>d.fix===fx)).map((fx)=>({id:"canonical_hreflang",fix:fx,evidence:page.canonicalHreflang.issues.join("; ")})),
    ...page.structuredData.fixes.filter((fx)=>!page.fixDetails.some((d)=>d.fix===fx)).map((fx)=>({id:"structured_data",fix:fx,evidence:page.structuredData.issues.join("; ")})),
    ...page.indexability.fixes.map((fx)=>({id:"indexability",fix:fx,evidence:page.indexability.issues.join("; ")}))];
  const markdown=`# Website audit: ${f.finalUrl}\n\nScore ${score}/100 (grade ${grade}) — page ${page.score}, headers ${headers.score} (${headers.grade}), agent files ${agentFileScore}.\nCanonical: ${page.canonicalHreflang.canonical.resolvedUrl || "missing"} (self-referencing=${page.canonicalHreflang.canonical.selfReferencing}); hreflang: ${page.canonicalHreflang.hreflang.count} alternate(s), x-default=${page.canonicalHreflang.hreflang.xDefault}. Issues: ${page.canonicalHreflang.issues.join("; ") || "none"}.\nJSON-LD: ${page.structuredData.validBlocks}/${page.structuredData.blockCount} block(s) valid, types=${page.structuredData.types.join(",") || "none"}. Issues: ${page.structuredData.issues.join("; ") || "none"}.\nIndexability: ${page.indexability.verdict}. Issues: ${page.indexability.issues.join("; ") || "none"}.\n\n## Quick fixes\n${quickFixes.slice(0,12).map(q=>`- ${q.fix}`).join("\n")||"- None"}\n`;
  return { ...page, score, grade, pageScore:page.score, headers, agentFiles, agentFileDetails, agentFileScore,
    scoring: weightedScoring("weighted composite: round(pageScore*0.6 + headersScore*0.25 + agentFileScore*0.15); pageScore/headersScore are equal-weight check scores (see page.scoring/headers.scoring), agentFileScore = round(presentAgentFiles/7*100)",
      { pageScore: page.score, pageWeight: 0.6, headersScore: headers.score, headersWeight: 0.25,
        agentFileScore, agentFilesWeight: 0.15,
        presentAgentFiles: Object.values(agentFiles).filter(x=>x.present).length, totalAgentFiles: 7 }, score),
    quickFixes, markdown, truncated:f.truncated,
    note:"One public URL + agent-discovery files. Static HTML/headers only (incl. WCAG static subset + static declared-colour contrast estimate, not rendered contrast; keyboard not checked), not a pentest or rendered-browser audit." };
}

// --- Cheap single checks ($0.002 routes) ---

export function analyzeMeta(html, finalUrl, status, headers = {}) {
  const base = analyzeHtml(html, finalUrl, status, 0, headers);
  const og = (prop) => new RegExp(`<meta[^>]+property=["']og:${prop}["'][^>]+content=["'][^"']+["']`, "i").test(html) ||
    new RegExp(`<meta[^>]+content=["'][^"']+["'][^>]+property=["']og:${prop}["']`, "i").test(html);
  const checks = [
    ...base.checks.filter((c) => ["title", "meta_description", "viewport_mobile", "single_h1"].includes(c.id)),
    { id: "og_title", pass: og("title"), detail: og("title") ? "present" : "missing og:title" },
    { id: "og_image", pass: og("image"), detail: og("image") ? "present" : "missing og:image" },
    { id: "canonical", pass: base.canonicalHreflang.canonical.present, detail: base.canonicalHreflang.canonical.present ? `canonical ${base.canonicalHreflang.canonical.resolvedUrl || "(no href)"} selfReferencing=${base.canonicalHreflang.canonical.selfReferencing}; hreflang ${base.canonicalHreflang.hreflang.count} alternate(s)` : "missing canonical link" },
    { id: "json_ld", pass: base.structuredData.validBlocks > 0 && base.structuredData.types.length > 0, detail: base.structuredData.types.length ? `valid JSON-LD types: ${base.structuredData.types.join(",")}` : (base.structuredData.present ? `JSON-LD present but unusable: ${base.structuredData.issues.join("; ")}` : "no JSON-LD block in static HTML") },
    { id: "html_lang", pass: /<html[^>]+lang=["'][a-z-]+["']/i.test(html), detail: html.match(/<html[^>]+lang=["']([a-z-]+)["']/i)?.[1] || "missing lang attribute" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "meta", url: finalUrl, status, title: base.title, canonicalHreflang: base.canonicalHreflang, structuredData: base.structuredData, indexability: base.indexability,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, scoring: scoringEvidence(checks),
    fixes: checks.filter((c) => !c.pass).map((c) => c.id), fixDetails: fixDetailsFor(checks) };
}

export function analyzeLlms(text, status, finalUrl) {
  const present = status === 200 && text.trim().length > 0 && !/^\s*</.test(text);
  const body = present ? text : "";
  const firstLine = body.split(/\r?\n/).find((l) => l.trim()) || "";
  const links = (body.match(/(?<!!)\[[^\]]+\]\((?!#)[^)\s]+\)/g) || []).length;
  const checks = [
    { id: "llms_present", pass: present, detail: `HTTP ${status}, ${Buffer.byteLength(text)} bytes${status === 200 && /^\s*</.test(text) ? ", HTML not markdown" : ""}` },
    { id: "llms_h1", pass: /^#\s+\S/.test(firstLine), detail: "first line is # title" },
    { id: "llms_summary", pass: /^>\s+\S/m.test(body), detail: "blockquote summary after title" },
    { id: "llms_links", pass: links >= 3, detail: `${links} markdown links` },
    { id: "llms_sections", pass: /^##\s+\S/m.test(body), detail: "has ## sections" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "llms", url: finalUrl, status, present,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, scoring: scoringEvidence(checks), fixes: checks.filter((c) => !c.pass).map((c) => c.id), fixDetails: fixDetailsFor(checks) };
}

const AI_CRAWLERS = ["GPTBot","ChatGPT-User","OAI-SearchBot","ClaudeBot","Claude-User","PerplexityBot","Perplexity-User","Google-Extended","Googlebot","Bingbot","CCBot","Applebot-Extended","Meta-ExternalAgent"];

export function analyzeRobots(text, status, finalUrl) {
  const present = status === 200 && text.trim().length > 0;
  // Group parse: consecutive User-agent lines share the rules that follow;
  // agent names are case-insensitive; comments stripped. Root access uses
  // longest matching Allow/Disallow pattern for "/", Allow wins ties.
  const groups = {};
  let agents = [], inRules = false;
  for (const rawLine of present ? text.split(/\r?\n/) : []) {
    const line = rawLine.replace(/#.*$/, "").trim();
    const m = line.match(/^(user-agent|disallow|allow)\s*:\s*(.*)$/i);
    if (!m) continue;
    const key = m[1].toLowerCase(), val = m[2].trim();
    if (key === "user-agent") {
      if (inRules) { agents = []; inRules = false; }
      const a = val.toLowerCase();
      if (!agents.includes(a)) agents.push(a);
      groups[a] ??= [];
    } else {
      inRules = true;
      for (const a of agents) groups[a]?.push({ type: key, pattern: val });
    }
  }
  const blocked = (bot) => {
    const rules = groups[bot.toLowerCase()] ?? groups["*"] ?? [];
    let best = null;
    for (const r of rules) {
      if (!r.pattern) continue;
      const pat = r.pattern.replace(/\*.*$/, "").replace(/\$$/, "");
      if (pat && "/".startsWith(pat) || pat === "/") {
        if (!best || pat.length > best.len || (pat.length === best.len && r.type === "allow"))
          best = { len: pat.length, type: r.type };
      }
    }
    return best?.type === "disallow";
  };
  const crawlers = Object.fromEntries(AI_CRAWLERS.map((b) => [b, present ? (blocked(b) ? "blocked" : "allowed") : "no robots.txt"]));
  const blockedList = AI_CRAWLERS.filter((b) => present && blocked(b));
  const checks = [
    { id: "robots_present", pass: present, detail: `HTTP ${status}, ${Buffer.byteLength(text)} bytes` },
    { id: "sitemap_declared", pass: present && /^\s*sitemap\s*:/im.test(text), detail: present && /^\s*sitemap\s*:/im.test(text) ? "Sitemap: line present" : "no Sitemap: line" },
    { id: "ai_crawlers_allowed", pass: present && blockedList.length === 0,
      detail: !present ? "no robots.txt" : blockedList.length ? `blocked: ${blockedList.join(",")}` : `all allowed: ${AI_CRAWLERS.join(",")}` },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "robots", url: finalUrl, status, present, aiCrawlers: crawlers,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, scoring: scoringEvidence(checks), fixes: checks.filter((c) => !c.pass).map((c) => c.id), fixDetails: fixDetailsFor(checks) };
}

export function analyzeHeaders(headers, finalUrl, status) {
  const h=(k)=>headers[k]||"";
  const checks=[
    {id:"https",pass:finalUrl.startsWith("https://"),detail:finalUrl.split("/")[0],fix:"Serve over HTTPS"},
    {id:"hsts",pass:Number(h("strict-transport-security").match(/max-age=(\d+)/)?.[1]||0)>=15552000,detail:h("strict-transport-security")||"missing (need max-age>=15552000)",fix:"Strict-Transport-Security: max-age=31536000; includeSubDomains"},
    {id:"csp",pass:Boolean(h("content-security-policy")),detail:!h("content-security-policy")?"missing":/unsafe-inline|unsafe-eval/.test(h("content-security-policy"))?"present but allows unsafe-inline/unsafe-eval":"present",fix:"Content-Security-Policy: default-src 'self'"},
    {id:"x_content_type_options",pass:h("x-content-type-options").toLowerCase()==="nosniff",detail:h("x-content-type-options")||"missing",fix:"X-Content-Type-Options: nosniff"},
    {id:"frame_protection",pass:Boolean(h("x-frame-options"))||/frame-ancestors/.test(h("content-security-policy")),detail:h("x-frame-options")||"missing",fix:"X-Frame-Options: SAMEORIGIN"},
    {id:"referrer_policy",pass:Boolean(h("referrer-policy")),detail:h("referrer-policy")||"missing",fix:"Referrer-Policy: strict-origin-when-cross-origin"},
    {id:"permissions_policy",pass:Boolean(h("permissions-policy")),detail:h("permissions-policy")?"present":"missing",fix:"Permissions-Policy: camera=(), microphone=(), geolocation=()"},
    {id:"cors_not_wildcard",pass:h("access-control-allow-origin")!=="*",detail:h("access-control-allow-origin")||"no CORS header",fix:"Restrict Access-Control-Allow-Origin to trusted origins"},
  ];
  const csp=h("content-security-policy");
  checks.push(
    {id:"csp_no_unsafe",pass:Boolean(csp)&&!/unsafe-inline|unsafe-eval/.test(csp),detail:csp?(/unsafe-inline|unsafe-eval/.test(csp)?"CSP allows unsafe-inline/eval":"CSP without unsafe"):"missing CSP",fix:"Remove 'unsafe-inline'/'unsafe-eval' from Content-Security-Policy; use nonces/hashes"},
    {id:"cookie_flags",pass:!/set-cookie/.test(JSON.stringify(headers))||/httponly/i.test(h("set-cookie")),detail:h("set-cookie")?"Set-Cookie present, check HttpOnly/Secure/SameSite":"no Set-Cookie on this response",fix:"Set cookies with HttpOnly; Secure; SameSite=Lax"},
    {id:"server_leak",pass:!h("server")||!/\d+\.\d+/.test(h("server")),detail:h("server")||"no Server header",fix:"Hide server version in Server header"},
    {id:"cache_control",pass:Boolean(h("cache-control")),detail:h("cache-control")||"missing",fix:"Cache-Control: public, max-age=3600 (tune per page)"},
  );
  const passed=checks.filter(c=>c.pass).length, score=Math.round(passed/checks.length*100);
  const grade=gradeFor(score);
  return {check:"headers",url:finalUrl,status,score,grade,passed:`${passed}/${checks.length}`,checks,scoring:scoringEvidence(checks),fixes:checks.filter(c=>!c.pass).map(c=>c.fix),fixDetails:fixDetailsFor(checks)};
}
// --- x402 pre-pay probe ($0.002 route, demand: Delynith x402-check $0.002) ---
// One UNPAID probe (no payment header ever sent): decode the target's 402
// PAYMENT-REQUIRED header/body and grade the terms before an agent pays.
const KNOWN_USDC = {
  "eip155:8453": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", // Base
  "eip155:84532": "0x036cbd53842c5426634e7929541ec2318f3dcf7e", // Base Sepolia
  "eip155:1": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", // Ethereum
  "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", // Polygon
  "eip155:42161": "0xaf88d065e77c8cc2239327c5edb3a432268e5831", // Arbitrum
  "eip155:10": "0x0b2c639c533813f4aa9d7837caf62653d097ff85", // Optimism
};
// v18: evaluate EVERY accepts[] option, not only accepts[0]. Multi-chain
// endpoints list several options (e.g. an unknown/non-EVM network first and
// Base USDC second, or a cheap option behind an expensive first one);
// grading only [0] could call a pay-safe endpoint caution, hide a cheaper
// known-USDC option, or hide a differing payTo/price in a later option.
// Selection is deterministic: among pay-safe candidates (exact scheme,
// known EVM USDC asset, valid non-zero EVM payTo, positive amount) the
// cheapest priceUsd wins, ties keep the earliest index; with no candidate
// option 0 is reported as before. Unknown-network/asset options are listed
// with priceUsd null, never priced or claimed safe. Score formula and the
// 11 check ids are unchanged; checks grade the SELECTED option.
export function analyzeX402(status, headers, bodyText, finalUrl, probeMethod = "POST") {
  let terms = null, headerOk = false;
  const hdr = headers["payment-required"] || headers["x-payment-required"] || "";
  if (hdr) { try { terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8")); headerOk = true; } catch { /* bad base64/json */ } }
  let bodyTerms = null;
  try { const b = JSON.parse(bodyText); if (Array.isArray(b.accepts)) bodyTerms = b; } catch { /* not json */ }
  if (!terms && bodyTerms) terms = bodyTerms;
  const rawAccepts = Array.isArray(terms?.accepts) ? terms.accepts : [];
  const normalizeOption = (o, index) => {
    const opt = o && typeof o === "object" ? o : {};
    const amountRaw = opt.amount ?? opt.maxAmountRequired ?? null;
    const network = opt.network || "";
    const asset = opt.asset || null;
    const payTo = opt.payTo || "";
    const scheme = opt.scheme || "";
    const knownNetwork = network in KNOWN_USDC;
    const knownUsdcAsset = knownNetwork && KNOWN_USDC[network] === String(asset || "").toLowerCase();
    const payToValidEvm = /^0x[0-9a-f]{40}$/i.test(payTo) && !/^0x0{40}$/i.test(payTo);
    const amountPositive = Number(amountRaw) > 0;
    return { index, scheme: scheme || null, network: network || null, asset,
      payTo: payTo || null, amount: amountRaw != null ? String(amountRaw) : null,
      // only known USDC (6 decimals); unknown asset/network = unknown price
      priceUsd: amountPositive && knownUsdcAsset ? Number(amountRaw) / 1e6 : null,
      maxTimeoutSeconds: opt.maxTimeoutSeconds ?? null,
      knownNetwork, knownUsdcAsset, payToValidEvm, amountPositive,
      paySafeCandidate: scheme === "exact" && knownUsdcAsset && payToValidEvm && amountPositive };
  };
  // v1-style terms with no accepts[] but top-level fields = one option.
  const options = rawAccepts.length ? rawAccepts.map(normalizeOption)
    : (terms && (terms.amount ?? terms.maxAmountRequired ?? terms.payTo) != null
        ? [normalizeOption(terms, 0)] : []);
  const candidates = options.filter((o) => o.paySafeCandidate);
  const selected = candidates.length
    ? candidates.reduce((best, o) => (o.priceUsd < best.priceUsd ? o : best))
    : (options[0] || null);
  const selectionBasis = !selected ? "no accepts[] option to select"
    : candidates.length
      ? `cheapest of ${candidates.length} pay-safe candidate(s) (exact + known EVM USDC + valid payTo) among ${options.length} accepts[] option(s); ties keep earliest index`
      : "no pay-safe candidate (exact + known EVM USDC + valid payTo) — first option reported, not claimed safe";
  const amount = selected?.amount ?? null;
  const payTo = selected?.payTo || "";
  const network = selected?.network || "";
  const asset = String(selected?.asset || "").toLowerCase();
  const scheme = selected?.scheme || "";
  const is402 = status === 402;
  // Header/body agreement over ALL options when both carry accepts[]
  // (a mismatch hiding in option 2+ previously passed); otherwise the
  // old first-amount comparison.
  const sig = (list) => list.map((o) => [o?.scheme || "", o?.network || "",
    String(o?.asset || "").toLowerCase(), String(o?.payTo || "").toLowerCase(),
    String(o?.amount ?? o?.maxAmountRequired ?? "")].join("|")).join(";");
  const bodyAgrees = !bodyTerms || !headerOk ||
    (Array.isArray(terms?.accepts) && terms.accepts.length
      ? sig(terms.accepts) === sig(bodyTerms.accepts)
      : String(bodyTerms.accepts?.[0]?.amount ?? bodyTerms.accepts?.[0]?.maxAmountRequired ?? "") === String(amount ?? ""));
  const optionWarnings = [];
  if (options.length > 1) {
    const payTos = new Set(options.map((o) => String(o.payTo || "").toLowerCase()).filter(Boolean));
    if (payTos.size > 1) optionWarnings.push(`accepts[] options name ${payTos.size} different payTo addresses — pay only the selected option's payTo`);
    const prices = new Set(candidates.map((o) => o.priceUsd));
    if (prices.size > 1) optionWarnings.push(`pay-safe options differ in price (${[...prices].sort((x, y) => x - y).map((x) => "$" + x).join(", ")}) — cheapest selected`);
    const unknown = options.filter((o) => !o.knownUsdcAsset);
    if (unknown.length) optionWarnings.push(`${unknown.length}/${options.length} option(s) on unknown network/asset — listed unpriced, not checked as USDC`);
    const sigs = options.map((o) => sig([o]));
    if (new Set(sigs).size < sigs.length) optionWarnings.push("duplicate accepts[] option(s) present");
  }
  if (options.length && !candidates.length)
    optionWarnings.push("no pay-safe candidate option — do not pay without manual verification");
  const sel = selected ? ` (selected option #${selected.index})` : "";
  const checks = [
    { id: "status_402", pass: is402, detail: `HTTP ${status} on unpaid ${probeMethod} probe` },
    { id: "payment_required_header", pass: headerOk, detail: headerOk ? "decodable PAYMENT-REQUIRED header" : "missing/undecodable header" },
    { id: "accepts_present", pass: Boolean(rawAccepts.length), detail: `${rawAccepts.length} accepts[] options${sel}` },
    { id: "scheme_exact", pass: scheme === "exact", detail: (scheme || "no scheme") + sel },
    { id: "known_network", pass: network in KNOWN_USDC, detail: (network || "no network") + sel },
    { id: "known_usdc_asset", pass: KNOWN_USDC[network] === asset && Boolean(asset), detail: (asset || "no asset") + sel },
    { id: "payto_valid", pass: Boolean(selected?.payToValidEvm), detail: (payTo || "no payTo") + sel },
    { id: "amount_positive", pass: Number(amount) > 0, detail: (amount != null ? `${amount} atomic units` : "no amount") + sel },
    { id: "https", pass: finalUrl.startsWith("https://"), detail: finalUrl.split("/")[0] },
    { id: "header_body_agree", pass: bodyAgrees, detail: bodyAgrees ? "header/body accepts[] options agree (or body has no terms)" : "MISMATCH header vs body accepts[] options — do not pay" },
    { id: "bazaar_discovery", pass: Boolean(terms?.extensions?.bazaar), detail: terms?.extensions?.bazaar ? "bazaar extension declared" : "no bazaar extension" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  const priceUsd = selected?.priceUsd ?? null;
  return { check: "x402", url: finalUrl, probeMethod, status, is402,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    verdict: !is402 ? "not-x402 (no 402 on unpaid probe — free, wrong method/path, or auth-gated)"
      : passed >= 9 ? "terms look pay-safe (still verify deliverable/reputation)"
      : "caution — terms incomplete/unusual, review checks before paying",
    terms: is402 ? { x402Version: terms?.x402Version ?? null, scheme, network, asset: selected?.asset || null,
      payTo, amount: amount != null ? String(amount) : null, priceUsd,
      maxTimeoutSeconds: selected?.maxTimeoutSeconds ?? null,
      resource: terms?.resource?.url || null, description: terms?.resource?.description || null,
      acceptsCount: rawAccepts.length,
      selectedOptionIndex: selected ? selected.index : null, selectionBasis,
      options: options.slice(0, 20), optionsTruncated: options.length > 20,
      optionWarnings } : null,
    checks, scoring: scoringEvidence(checks),
    notChecked: [
      "unknown-network / non-EVM accepts[] options are listed unpriced (priceUsd null) — asset identity, decimals and payTo validity on those chains NOT checked",
      "facilitator settlement and deliverable quality NOT probed (unpaid probe only, no payment sent)",
    ],
    warnings: checks.filter((c) => !c.pass).map((c) => c.id) };
}
export async function probeX402(raw, method = "POST") {
  const m = String(method || "POST").toUpperCase();
  if (!["GET", "POST"].includes(m)) throw new Error("method must be GET or POST");
  const u = await assertPublicUrl(raw);
  const res = await fetch(u, { method: m, redirect: "follow", signal: AbortSignal.timeout(8000),
    headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; x402 pre-pay probe, unpaid)", ...(m === "POST" ? { "content-type": "application/json" } : {}) },
    ...(m === "POST" ? { body: "{}" } : {}) });
  const text = Buffer.from(await res.arrayBuffer()).subarray(0, 512 * 1024).toString("utf8");
  return analyzeX402(res.status, Object.fromEntries(res.headers.entries()), text, res.url || u.href, m);
}
// --- Agent-readiness bundle ($0.004 route) ---
// One call = meta + llms + robots + headers (4x$0.002 singles = $0.008;
// bundle $0.004). Demand: Agent Reader agent-ready $0.004, Delynith
// ai-readiness $0.005 (round-demand.md). Pure combiner + one home fetch
// reused for meta/headers, plus /llms.txt and /robots.txt fetches.
export function combineAgentReady({ meta, llms, robots, headers, url, redirectChain = [], requestedUrl = null }) {
  const parts = { meta, llms, robots, headers };
  const score = Math.round((meta.score + llms.score + robots.score + headers.score) / 4);
  const grade = gradeFor(score);
  const fixes = Object.entries(parts).flatMap(([k, p]) =>
    (p.fixes || []).map((f) => `${k}: ${f}`));
  return { check: "agent-ready", url, requestedUrl: requestedUrl || url,
    redirectChain, redirectHops: redirectChain.length,
    crossHostRedirect: Boolean(requestedUrl && new URL(requestedUrl).hostname !== new URL(url).hostname),
    score, grade,
    scoring: weightedScoring("mean of 4 part scores: round((meta+llms+robots+headers)/4); each part is an equal-weight check score (see parts.*.scoring)",
      { meta: meta.score, llms: llms.score, robots: robots.score, headers: headers.score, weightEach: 0.25 }, score),
    verdict: score >= 75 ? "agent-ready: AI crawlers/agents can read and trust this site"
      : score >= 50 ? "partly agent-ready: fix list below, llms/robots first"
      : "not agent-ready: agents likely cannot read/trust this site yet",
    parts, fixes,
    quickFixes: fixes.map(f=>({fix:f})),
    markdown: `# Agent readiness: ${url}\n\nScore ${score}/100 (grade ${grade}).\n\n## Fixes\n${fixes.map(f=>`- ${f}`).join("\n")||"- None"}\n` };
}
export async function agentReadyUrl(raw, opts = {}) {
  const validate = opts.validateUrl || assertPublicUrl;
  const u = await validate(raw);
  const home = await fetchCapped(u, validate);
  const meta = analyzeMeta(home.text, home.finalUrl, home.status);
  const headers = analyzeHeaders(home.headers, home.finalUrl, home.status);
  const origin = new URL(home.finalUrl).origin;
  const fetchPart = async (file, fn) => {
    try { const f = await fetchCapped(await validate(new URL(file, origin).href), validate);
      return fn(f.text, f.status, f.finalUrl);
    } catch (e) { return fn("", 0, new URL(file, origin).href); }
  };
  const [llms, robots] = await Promise.all([
    fetchPart("/llms.txt", analyzeLlms), fetchPart("/robots.txt", analyzeRobots)]);
  return combineAgentReady({ meta, llms, robots, headers, url: home.finalUrl,
    redirectChain: home.redirectChain || [], requestedUrl: u.href });
}
export async function checkUrl(kind, raw, opts = {}) {
  const u = await assertPublicUrl(raw);
  if (kind === "x402") return probeX402(u.href, opts.method);
  if (kind === "headers") { const f=await fetchCapped(u); return analyzeHeaders(f.headers,f.finalUrl,f.status); }
  if (kind === "meta") {
    const f = await fetchCapped(u);
    return analyzeMeta(f.text, f.finalUrl, f.status, f.headers);
  }
  const file = kind === "llms" ? "/llms.txt" : "/robots.txt";
  const target = await assertPublicUrl(new URL(file, u.origin).href);
  const f = await fetchCapped(target);
  return kind === "llms" ? analyzeLlms(f.text, f.status, f.finalUrl)
    : analyzeRobots(f.text, f.status, f.finalUrl);
}

// --- llms.txt generator ($0.005 route) ---
// Demand evidence 31 Dec 2026: multiple x402 sellers charge $0.002-$0.015
// for llms.txt generation (deliverable, not just a check). We crawl homepage
// + sitemap (SSRF-guarded, capped) and synthesize spec-shaped llms.txt.
const stripTags = (s) => s.replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&").replace(/&quot;/g, '"')
  .replace(/&#39;|&apos;/g, "'").replace(/\s+/g, " ").trim();
const cleanMd = (s) => { const t = stripTags(String(s || "")).replace(/[\[\]()]/g, ""); return t.length > 120 ? t.slice(0, 117).replace(/\s+\S*$/, "") + "…" : t; };

export function composeLlmsTxt({ title, summary, origin, pages, includeSitemap = true, includeRobots = true }) {
  const seen = new Set(); const links = [];
  for (const p of pages || []) {
    try {
      const u = new URL(p.url, origin);
      if (u.origin !== new URL(origin).origin) continue;
      u.hash = "";
      if (seen.has(u.href)) continue;
      seen.add(u.href);
      links.push({ url: u.href, label: cleanMd(p.label) || u.pathname, note: cleanMd(p.note) });
      if (links.length >= 40) break;
    } catch { /* skip bad url */ }
  }
  const docs = links.filter((l) => /\/(docs?|api|guide|reference|blog|about|pricing|faq)(\/|$)/i.test(new URL(l.url).pathname));
  const rest = links.filter((l) => !docs.includes(l));
  const line = (l) => `- [${l.label}](${l.url})${l.note ? `: ${l.note}` : ""}`;
  let out = `# ${cleanMd(title) || new URL(origin).hostname}\n\n`;
  if (summary) out += `> ${cleanMd(summary).slice(0, 300)}\n\n`;
  out += `## Key pages\n\n${(docs.length ? docs : rest.slice(0, 10)).map(line).join("\n") || `- [Home](${origin}/)`}\n`;
  const more = docs.length ? rest : rest.slice(10);
  if (more.length) out += `\n## More\n\n${more.map(line).join("\n")}\n`;
  const optional = [...(includeSitemap ? [`- [Sitemap](${origin}/sitemap.xml): XML sitemap`] : []),
    ...(includeRobots ? [`- [Robots](${origin}/robots.txt): crawler rules`] : [])];
  if (optional.length) out += `\n## Optional\n\n${optional.join("\n")}\n`;
  return out;
}

export async function generateLlms(raw) {
  const u = await assertPublicUrl(raw);
  const home = await fetchCapped(u);
  const origin = new URL(home.finalUrl).origin;
  const title = stripTags(home.text.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1] || "") || new URL(origin).hostname;
  const summary = home.text.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i)?.[1] ||
    home.text.match(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i)?.[1] || "";
  const pages = [{ url: home.finalUrl, label: title, note: summary }];
  for (const m of home.text.matchAll(/<a\b[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    const label = stripTags(m[2]);
    if (label.length >= 2) pages.push({ url: m[1], label });
    if (pages.length > 120) break;
  }
  let sitemapUrls = 0, sitemapPresent = false, robotsPresent = false;
  try {
    const sm = await fetchCapped(await assertPublicUrl(new URL("/sitemap.xml", origin).href));
    sitemapPresent = sm.status === 200 && /<loc>/i.test(sm.text);
    if (sitemapPresent) {
      for (const m of sm.text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
        pages.push({ url: m[1], label: "" }); sitemapUrls++;
        if (sitemapUrls >= 40) break;
      }
    }
  } catch { /* sitemap optional */ }
  let existing = null;
  try {
    const ex = await fetchCapped(await assertPublicUrl(new URL("/llms.txt", origin).href));
    existing = analyzeLlms(ex.text, ex.status, ex.finalUrl);
  } catch { /* optional */ }
  try {
    const rb = await fetchCapped(await assertPublicUrl(new URL("/robots.txt", origin).href));
    robotsPresent = rb.status === 200 && rb.text.trim().length > 0;
  } catch { /* optional */ }
  const llmsTxt = composeLlmsTxt({ title, summary, origin, pages, includeSitemap: sitemapPresent, includeRobots: robotsPresent });
  const linksInOutput = (llmsTxt.match(/(?<!!)\[[^\]]+\]\([^)]+\)/g) || []).length;
  return { generate: "llms.txt", url: home.finalUrl, title,
    pagesUsed: Math.max(0, linksInOutput - (sitemapPresent ? 1 : 0) - (robotsPresent ? 1 : 0)),
    sitemapUrls, sitemapPresent, robotsPresent,
    existingScore: existing?.score ?? null, existingPresent: existing?.present ?? false,
    install: "Save llmsTxt as /llms.txt at site root (text/plain, UTF-8).",
    llmsTxt, generatedScore: analyzeLlms(llmsTxt, 200, `${origin}/llms.txt`).score,
    scoring: weightedScoring("generatedScore = analyzeLlms(generated llms.txt) equal-weight check score (llms_present/h1/summary/links/sections); existingScore is the same scorer on the site's current /llms.txt, null if absent/unreachable",
      { existingScore: existing?.score ?? null, generatedChecks: "llms_present,llms_h1,llms_summary,llms_links,llms_sections" },
      analyzeLlms(llmsTxt, 200, `${origin}/llms.txt`).score) };
}

// --- Pre-pay verdict bundle ($0.005): x402 terms + payTo on-chain activity ---
// Demand: address-safety $0.005 (true402), wallet screen $0.003 (Nightshift),
// BlockSec light screening $0.20. One call answers: should I pay this endpoint?
const BASE_RPCS = ["https://mainnet.base.org","https://base.drpc.org","https://base-rpc.publicnode.com"];
const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
async function rpc(method, params) {
  for (const u of BASE_RPCS) {
    try {
      const r = await fetch(u, { method:"POST", signal: AbortSignal.timeout(6000),
        headers:{"content-type":"application/json"},
        body: JSON.stringify({jsonrpc:"2.0",id:1,method,params}) });
      const j = await r.json();
      if (j && j.result !== undefined) return j.result;
    } catch { /* next rpc */ }
  }
  return null;
}
export function scorePrepay(x402, wallet) {
  const reasons = [];
  let score = x402.score * 0.6;
  const walletPoints = { txActivity: 0, usdcHeld: 0, isContract: 0, ethHeld: 0 };
  if (!x402.is402) reasons.push("endpoint did not return 402 terms");
  if (x402.terms?.acceptsCount > 1)
    reasons.push(`selected accepts[] option #${x402.terms.selectedOptionIndex} of ${x402.terms.acceptsCount}: ${x402.terms.selectionBasis}` +
      (x402.terms.optionWarnings?.length ? `; warnings: ${x402.terms.optionWarnings.join("; ")}` : ""));
  if (wallet) {
    if (wallet.txCount > 100) { score += 20; walletPoints.txActivity = 20; reasons.push(`payTo active: ${wallet.txCount} txs`); }
    else if (wallet.txCount > 0) { score += 10; walletPoints.txActivity = 10; reasons.push(`payTo has ${wallet.txCount} txs`); }
    else reasons.push("payTo has 0 outgoing txs (fresh or receive-only)");
    if (wallet.usdc > 0) { score += 10; walletPoints.usdcHeld = 10; reasons.push(`payTo holds ${wallet.usdc} USDC`); }
    if (wallet.isContract) { score += 5; walletPoints.isContract = 5; reasons.push("payTo is a contract"); }
    if (wallet.eth > 0) { score += 5; walletPoints.ethHeld = 5; }
  } else reasons.push("payTo on-chain lookup unavailable");
  score = Math.min(100, Math.round(score));
  const verdict = !x402.is402 ? "AVOID — not a verifiable x402 endpoint"
    : score >= 75 ? "PAY — terms valid, payTo active on Base"
    : score >= 50 ? "CAUTION — terms ok, payTo history thin; pay small first"
    : "AVOID — terms/history too weak";
  return { score, verdict, reasons,
    scoring: weightedScoring("round(min(100, x402TermsScore*0.6 + walletPoints)); walletPoints: txActivity 20 (>100 txs) or 10 (>0), usdcHeld 10, isContract 5, ethHeld 5; x402TermsScore is the equal-weight /check/x402 score",
      { x402TermsScore: x402.score, termsWeight: 0.6, walletPoints,
        walletLookup: wallet ? "ok" : "unavailable" }, score) };
}
export async function prepayUrl(raw, method = "POST") {
  const x402 = await probeX402(raw, method);
  let wallet = null;
  const payTo = x402.terms?.payTo;
  if (payTo && /^0x[0-9a-f]{40}$/i.test(payTo) && x402.terms.network === "eip155:8453") {
    const pad = payTo.slice(2).toLowerCase().padStart(64, "0");
    const [bal, nonce, code, usdcRaw] = await Promise.all([
      rpc("eth_getBalance",[payTo,"latest"]),
      rpc("eth_getTransactionCount",[payTo,"latest"]),
      rpc("eth_getCode",[payTo,"latest"]),
      rpc("eth_call",[{to:USDC_BASE,data:"0x70a08231"+pad},"latest"]),
    ]);
    if (bal !== null || nonce !== null) wallet = {
      address: payTo, chain: "Base (eip155:8453)",
      eth: bal ? Number(BigInt(bal)) / 1e18 : 0,
      usdc: usdcRaw && usdcRaw !== "0x" ? Number(BigInt(usdcRaw)) / 1e6 : 0,
      txCount: nonce ? Number(BigInt(nonce)) : 0,
      isContract: Boolean(code && code !== "0x"),
    };
  }
  const s = scorePrepay(x402, wallet);
  return { check:"prepay", url: x402.url, priceUsd: x402.terms?.priceUsd ?? null,
    ...s, terms: x402.terms, payToWallet: wallet,
    x402Checks: x402.checks, warnings: x402.warnings,
    note: "Unpaid probe only — no payment sent to target. Verdict is evidence, not a guarantee." };
}

// --- URL safety / trust verdict ($0.005 route, lane2 31 Dec 2026; v7+v8) ---
// v7: phishing-blocklist lookup + redirect-hop reporting.
// v8 (company-match round 3 lane A): second licence-clean blocklist,
// punycode/homograph + brand-lookalike detection, TLS certificate
// expiry/issuer check, RDAP domain-age check. Prices/routes unchanged.
// Blocklist sources (free, public, fetched at runtime, cached 6h):
//  1. MetaMask eth-phishing-detect src/config.json (blacklist+whitelist;
//     Don't Be A Dick Public License v1.2 — runtime lookup only).
//  2. Phishing.Database ACTIVE domains via phish.co.za/latest (MIT
//     License, runtime lookup only, list not republished; live-checked
//     31 Dec 2026: HTTP 200, 11,048,966 bytes, updated same day. The
//     GitHub raw path 404s — that is why v7 did not wire it; the
//     project's own distribution host works.) Rejected alternatives:
//     OpenPhish community feed (non-commercial only) and abuse.ch
//     URLhaus (authenticated, not-for-profit free use, commercial use
//     may need a paid Spamhaus subscription) — neither is licence-clean
//     for a paid API, so neither is used.
// Honesty rules: a fetch/parse failure is status "unknown" and caps the
// verdict at CAUTION (never fake SAFE); "not_listed" means only "not in
// the checked lists", never "safe". A listed requested host is NOT
// fetched at all, and every redirect hop is checked against the loaded
// lists BEFORE it is fetched (blocklist guard), so a redirect to a
// listed host is never fetched either. TLS/RDAP failures are "unknown",
// never safe. Lookalike detection is a curated brand list (v9: 196) +
// confusable-skeleton heuristics — absence of a hit is not proof.

export const PHISHING_SOURCE = {
  name: "MetaMask eth-phishing-detect",
  url: "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json",
  repo: "https://github.com/MetaMask/eth-phishing-detect",
  license: "Don't Be A Dick Public License v1.2 (runtime lookup only, list not republished)",
};
export const PHISHING_DB_SOURCE = {
  name: "Phishing.Database ACTIVE domains",
  url: "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
  repo: "https://github.com/Phishing-Database/Phishing.Database",
  license: "MIT License (runtime lookup only, list not republished)",
};
const PHISHING_TTL_MS = 6 * 60 * 60 * 1000;
let phishingCache = null; // {blacklist:Set, whitelist:Set, fetchedAt, entries, version}
let phishingInflight = null;
let phishingDbCache = null;
let phishingDbInflight = null;
// Failure backoff: a dead/slow list must not add its full timeout to
// every buyer call. After a cold failure, report UNKNOWN fast for
// 10 minutes, then retry. (Phishing.Database is ~11MB and its host
// throttled to ~14s in live checks 31 Dec 2026; server boot warm-up +
// 5h refresh keep the 6h cache hot so buyers normally never wait.)
let phishingLastFailure = null;
let phishingDbLastFailure = null;
const BLOCKLIST_FAILURE_BACKOFF_MS = 10 * 60 * 1000;
export function resetPhishingBlocklistCache() {
  phishingCache = null; phishingInflight = null;
  phishingDbCache = null; phishingDbInflight = null;
  phishingLastFailure = null; phishingDbLastFailure = null;
}
const normHost = (h) => String(h || "").trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
async function fetchCappedText(fetchImpl, url, cap, timeoutMs, ua) {
  const res = await fetchImpl(url, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: { "user-agent": ua },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  let text;
  if (res.body?.getReader) {
    const reader = res.body.getReader(); const chunks = []; let total = 0;
    for (;;) { const { done, value } = await reader.read(); if (done) break;
      total += value.length;
      if (total > cap) { await reader.cancel().catch(() => {}); throw new Error("response too large"); }
      chunks.push(value); }
    text = Buffer.concat(chunks).toString("utf8");
  } else text = await res.text();
  if (Buffer.byteLength(text) > cap) throw new Error("response too large");
  return text;
}
async function fetchPhishingConfig(fetchImpl) {
  const text = await fetchCappedText(fetchImpl, PHISHING_SOURCE.url, 16 * 1024 * 1024, 6000,
    "GabbarAuditBot/0.1 (AI agent; x402 url-safety blocklist lookup)");
  const cfg = JSON.parse(text);
  if (!Array.isArray(cfg.blacklist) || cfg.blacklist.length < 1000)
    throw new Error("blocklist config shape unexpected (no blacklist array)");
  return { blacklist: new Set(cfg.blacklist.map(normHost).filter(Boolean)),
    whitelist: new Set((cfg.whitelist || []).map(normHost).filter(Boolean)),
    entries: cfg.blacklist.length, version: cfg.version ?? null, fetchedAt: Date.now() };
}
export async function loadPhishingBlocklist(opts = {}) {
  const now = opts.now ?? Date.now();
  if (phishingCache && now - phishingCache.fetchedAt < PHISHING_TTL_MS)
    return { ...phishingCache, stale: false };
  if (!phishingCache && phishingLastFailure &&
      now - phishingLastFailure.at < BLOCKLIST_FAILURE_BACKOFF_MS)
    throw new Error(phishingLastFailure.error);
  if (!phishingInflight) {
    phishingInflight = fetchPhishingConfig(opts.fetchImpl || fetch)
      .then((cfg) => { phishingCache = cfg; return cfg; })
      .finally(() => { phishingInflight = null; });
  }
  try { const cfg = await phishingInflight; phishingLastFailure = null;
    return { ...cfg, stale: false }; }
  catch (e) {
    phishingLastFailure = { at: Date.now(), error: String(e.message || e) };
    if (phishingCache) return { ...phishingCache, stale: true, refreshError: String(e.message || e) };
    throw e;
  }
}
// Phishing.Database ACTIVE domains: one hostname per line, ~11MB live.
// Parse defensively: hostname-shaped lines only, comments/blank skipped.
export function parsePhishingDatabaseList(text) {
  const blacklist = new Set();
  for (const line of String(text || "").split(/\r?\n/)) {
    const h = normHost(line);
    if (!h || h.startsWith("#")) continue;
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(h)) continue;
    blacklist.add(h);
  }
  if (blacklist.size < 1000)
    throw new Error("Phishing.Database list shape unexpected (too few hostname lines)");
  return { blacklist, whitelist: new Set(), entries: blacklist.size,
    version: null, fetchedAt: Date.now() };
}
export async function loadPhishingDatabaseBlocklist(opts = {}) {
  const now = opts.now ?? Date.now();
  if (phishingDbCache && now - phishingDbCache.fetchedAt < PHISHING_TTL_MS)
    return { ...phishingDbCache, stale: false };
  if (!phishingDbCache && phishingDbLastFailure &&
      now - phishingDbLastFailure.at < BLOCKLIST_FAILURE_BACKOFF_MS)
    throw new Error(phishingDbLastFailure.error);
  if (!phishingDbInflight) {
    phishingDbInflight = fetchCappedText(opts.fetchImpl || fetch, PHISHING_DB_SOURCE.url,
        24 * 1024 * 1024, 20000,
        "GabbarAuditBot/0.1 (AI agent; x402 url-safety blocklist lookup)")
      .then((text) => { const cfg = parsePhishingDatabaseList(text); phishingDbCache = cfg; return cfg; })
      .finally(() => { phishingDbInflight = null; });
  }
  try { const cfg = await phishingDbInflight; phishingDbLastFailure = null;
    return { ...cfg, stale: false }; }
  catch (e) {
    phishingDbLastFailure = { at: Date.now(), error: String(e.message || e) };
    if (phishingDbCache) return { ...phishingDbCache, stale: true, refreshError: String(e.message || e) };
    throw e;
  }
}
// Longest-suffix match wins: a specific blacklist entry beats a whitelist
// parent, and a whitelist entry beats a blacklist parent.
function suffixMatch(host, set) {
  if (!set) return null;
  const labels = normHost(host).split(".").filter(Boolean);
  for (let i = 0; i + 1 < labels.length; i++) {
    const cand = labels.slice(i).join(".");
    if (set.has(cand)) return cand;
  }
  return null;
}
export function matchPhishingHost(host, list) {
  const black = suffixMatch(host, list.blacklist);
  if (!black) return null;
  const white = suffixMatch(host, list.whitelist);
  if (white && white.split(".").length >= black.split(".").length) return null;
  return black;
}
// Load both lists (parallel). Fixture injection for tests: opts.lists =
// {primary, secondary} uses exactly those (null = that source unknown);
// legacy opts.list alone = single-source fixture (v7 test contract);
// opts.list/opts.list2 individually override that source. A failed load
// is returned as {loadError} so callers report UNKNOWN, never SAFE.
export async function loadBlocklists(opts = {}) {
  if (opts.lists) return { primary: opts.lists.primary ?? null,
    secondary: opts.lists.secondary ?? null, fixture: true };
  if (opts.list && !opts.list2)
    return { primary: opts.list, secondary: null, fixtureSingle: true };
  const settle = async (p) => { try { return await p; }
    catch (e) { return { loadError: String(e.message || e) }; } };
  const [primary, secondary] = await Promise.all([
    opts.list ? Promise.resolve(opts.list) : settle(loadPhishingBlocklist(opts)),
    opts.list2 ? Promise.resolve(opts.list2) : settle(loadPhishingDatabaseBlocklist(opts)),
  ]);
  return { primary, secondary };
}
const listUsable = (l) => Boolean(l && l.blacklist && !l.loadError);
function sourceReport(meta, list, checkedHosts, whitelist, now) {
  const base = { name: meta.name, url: meta.url, license: meta.license };
  if (!listUsable(list))
    return { ...base, status: "unknown", listed: [], entries: null, fetchedAt: null,
      error: `blocklist fetch failed: ${list?.loadError || "not loaded"} — phishing status UNKNOWN, not safe` };
  const listed = checkedHosts
    .map((host) => ({ host, matchedEntry: matchPhishingHost(host, list), source: meta.name }))
    .filter((x) => x.matchedEntry)
    // A MetaMask-whitelisted host (known-good) is not blocked by a
    // less-specific second-list entry; a more specific entry still wins.
    .filter((x) => {
      const white = suffixMatch(x.host, whitelist);
      return !(white && white.split(".").length >= x.matchedEntry.split(".").length &&
        meta.name !== PHISHING_SOURCE.name);
    });
  return { ...base, status: listed.length ? "listed" : "not_listed", listed,
    entries: list.entries, listVersion: list.version ?? null,
    fetchedAt: new Date(list.fetchedAt).toISOString(),
    cacheAgeSeconds: Math.max(0, Math.round((now - list.fetchedAt) / 1000)),
    stale: Boolean(list.stale),
    ...(list.refreshError ? { refreshError: list.refreshError } : {}) };
}
export async function checkPhishingHosts(hosts, opts = {}) {
  const checkedHosts = [...new Set((hosts || []).map(normHost).filter(Boolean))];
  const now = opts.now ?? Date.now();
  const lists = await loadBlocklists(opts);
  const whitelist = listUsable(lists.primary) ? lists.primary.whitelist : null;
  const sources = [sourceReport(PHISHING_SOURCE, lists.primary, checkedHosts, whitelist, now)];
  if (!lists.fixtureSingle)
    sources.push(sourceReport(PHISHING_DB_SOURCE, lists.secondary, checkedHosts, whitelist, now));
  const listed = sources.flatMap((s) => s.listed);
  const anyUnknown = sources.some((s) => s.status === "unknown");
  const status = listed.length ? "listed" : anyUnknown ? "unknown" : "not_listed";
  const knownEntries = sources.map((s) => s.entries).filter((x) => x != null);
  return { source: sources.map((s) => s.name).join(" + "),
    sourceUrl: PHISHING_SOURCE.url, checkedHosts, sources, status, listed,
    entries: knownEntries.length ? knownEntries.reduce((a, b) => a + b, 0) : null,
    listVersion: sources[0].listVersion ?? null,
    fetchedAt: sources.find((s) => s.fetchedAt)?.fetchedAt ?? null,
    cacheAgeSeconds: sources.find((s) => s.cacheAgeSeconds != null)?.cacheAgeSeconds ?? null,
    stale: sources.some((s) => s.stale),
    ...(anyUnknown ? { error: sources.filter((s) => s.error).map((s) => `${s.name}: ${s.error}`).join("; ") } : {}),
    meaning: listed.length
      ? "host is on a checked phishing blocklist — do not open, connect a wallet, or pay"
      : status === "unknown"
        ? "at least one blocklist could not be checked — phishing status UNKNOWN, not safe"
        : "host not found in the checked blocklists — that is NOT proof the site is safe" };
}
// Redirect guard: validate() for fetchCapped that refuses a blocklisted
// hop BEFORE any DNS/fetch of that host. Unknown lists cannot guard;
// the verdict is then capped at CAUTION by checkPhishingHosts.
export function makeBlocklistGuard(lists) {
  const usable = [[PHISHING_SOURCE, lists?.primary], [PHISHING_DB_SOURCE, lists?.secondary]]
    .filter(([, l]) => listUsable(l));
  const whitelist = listUsable(lists?.primary) ? lists.primary.whitelist : null;
  return async (rawUrl) => {
    const host = normHost(new URL(rawUrl).hostname);
    for (const [meta, list] of usable) {
      const matchedEntry = matchPhishingHost(host, list);
      if (!matchedEntry) continue;
      const white = suffixMatch(host, whitelist);
      if (meta.name !== PHISHING_SOURCE.name && white &&
          white.split(".").length >= matchedEntry.split(".").length) continue;
      const e = new Error(`redirect/request to blocklisted host ${host} (entry ${matchedEntry} on ${meta.name}) — not fetched`);
      e.code = "BLOCKLISTED_HOST"; e.host = host; e.matchedEntry = matchedEntry; e.source = meta.name;
      throw e;
    }
    return assertPublicUrl(rawUrl);
  };
}

// --- Homograph / brand-lookalike detection (v8, corpus expanded v9) ---
// Curated brand list (brand -> official registrable domains), expanded
// 26 -> 196 in v9: crypto/wallets/exchanges, payments/banks (incl.
// India), big tech/social, commerce, gaming, AI and delivery brands
// that are commonly impersonated. Inclusion criteria, to limit false
// positives: distinctive brand strings only — generic English words
// (target, square, notion, zoom, brave, booking...) and hosting-suffix
// domains whose subdomains are user sites (wordpress.com, netlify.app)
// are deliberately excluded. Official domains are curated best-effort;
// a match is not a safety guarantee and a non-match is a signal, not
// proof of phishing. Heuristics: punycode decode, confusable-character
// skeleton (Cyrillic/Greek/fullwidth lookalikes + leet digits +
// rn->m/vv->w), brand token in subdomain/labels with lure words,
// edit-distance typosquats (common-word/plural near-misses such as
// canvas~canva or stream~steam are recorded as info, not flagged).
// Exact brand SLD on a 2-letter ccTLD (google.de pattern) is treated as
// the brand's own ccTLD, not a lookalike; exact brand on other TLDs
// (paypal.xyz pattern) is flagged. Legit single-script IDNs are noted,
// not penalised. No hit != proof of legitimacy.
const BRANDS = [
  // original v8 corpus (26)
  ["paypal", ["paypal.com", "paypal.me"]], ["google", ["google.com"]],
  ["apple", ["apple.com", "icloud.com"]],
  ["microsoft", ["microsoft.com", "live.com", "outlook.com", "office.com"]],
  ["amazon", ["amazon.com"]], ["metamask", ["metamask.io"]],
  ["coinbase", ["coinbase.com"]], ["binance", ["binance.com"]],
  ["github", ["github.com"]], ["facebook", ["facebook.com", "fb.com"]],
  ["instagram", ["instagram.com"]], ["whatsapp", ["whatsapp.com"]],
  ["netflix", ["netflix.com"]], ["chase", ["chase.com", "jpmorganchase.com"]],
  ["wellsfargo", ["wellsfargo.com"]], ["bankofamerica", ["bankofamerica.com"]],
  ["openai", ["openai.com", "chatgpt.com"]], ["anthropic", ["anthropic.com", "claude.ai"]],
  ["linkedin", ["linkedin.com"]], ["dropbox", ["dropbox.com"]],
  ["adobe", ["adobe.com"]], ["steam", ["steampowered.com", "steamcommunity.com"]],
  ["ledger", ["ledger.com"]], ["trezor", ["trezor.io"]],
  ["uniswap", ["uniswap.org"]], ["opensea", ["opensea.io"]],
  // crypto exchanges / wallets / protocols / explorers (v9)
  ["kraken", ["kraken.com"]], ["bitstamp", ["bitstamp.net"]],
  ["bitfinex", ["bitfinex.com"]], ["kucoin", ["kucoin.com"]],
  ["bybit", ["bybit.com"]], ["okx", ["okx.com"]],
  ["huobi", ["huobi.com", "htx.com"]], ["coinmarketcap", ["coinmarketcap.com"]],
  ["coingecko", ["coingecko.com"]], ["etherscan", ["etherscan.io"]],
  ["basescan", ["basescan.org"]], ["solscan", ["solscan.io"]],
  ["trustwallet", ["trustwallet.com"]], ["solflare", ["solflare.com"]],
  ["electrum", ["electrum.org"]], ["myetherwallet", ["myetherwallet.com"]],
  ["pancakeswap", ["pancakeswap.finance"]], ["aave", ["aave.com"]],
  ["lido", ["lido.fi"]], ["magiceden", ["magiceden.io"]],
  ["rarible", ["rarible.com"]], ["arbitrum", ["arbitrum.io"]],
  ["solana", ["solana.com"]], ["ethereum", ["ethereum.org"]],
  ["cardano", ["cardano.org"]], ["polkadot", ["polkadot.network"]],
  ["chainlink", ["chain.link"]], ["tezos", ["tezos.com"]],
  ["algorand", ["algorand.com"]], ["ripple", ["ripple.com"]],
  ["dogecoin", ["dogecoin.com"]], ["tether", ["tether.to"]],
  ["walletconnect", ["walletconnect.com", "reown.com"]],
  ["zerion", ["zerion.io"]], ["debank", ["debank.com"]],
  // payments / banks / fintech (v9)
  ["stripe", ["stripe.com"]], ["venmo", ["venmo.com"]],
  ["cashapp", ["cash.app"]], ["zelle", ["zellepay.com"]],
  ["revolut", ["revolut.com"]], ["monzo", ["monzo.com"]],
  ["hsbc", ["hsbc.com"]], ["barclays", ["barclays.com", "barclays.co.uk"]],
  ["lloyds", ["lloydsbank.com", "lloydsbank.co.uk"]], ["natwest", ["natwest.com"]],
  ["santander", ["santander.com", "santander.co.uk"]], ["bbva", ["bbva.com"]],
  ["deutschebank", ["deutschebank.de"]], ["commerzbank", ["commerzbank.de"]],
  ["creditsuisse", ["credit-suisse.com"]], ["goldmansachs", ["goldmansachs.com"]],
  ["morganstanley", ["morganstanley.com"]], ["jpmorgan", ["jpmorgan.com", "jpmorganchase.com"]],
  ["citibank", ["citibank.com", "citi.com"]],
  ["americanexpress", ["americanexpress.com", "amex.com"]],
  ["capitalone", ["capitalone.com"]], ["usbank", ["usbank.com"]],
  ["scotiabank", ["scotiabank.com"]], ["westpac", ["westpac.com.au", "westpac.co.nz"]],
  ["commbank", ["commbank.com.au"]],
  // India payments / brokers / commerce (v9)
  ["hdfcbank", ["hdfcbank.com"]], ["icicibank", ["icicibank.com"]],
  ["axisbank", ["axisbank.com"]], ["kotak", ["kotak.com"]],
  ["paytm", ["paytm.com"]], ["phonepe", ["phonepe.com"]],
  ["bharatpe", ["bharatpe.com"]], ["razorpay", ["razorpay.com"]],
  ["zerodha", ["zerodha.com"]], ["groww", ["groww.in"]],
  ["upstox", ["upstox.com"]], ["wazirx", ["wazirx.com"]],
  ["zebpay", ["zebpay.com"]], ["coinswitch", ["coinswitch.co"]],
  ["flipkart", ["flipkart.com"]], ["myntra", ["myntra.com"]],
  ["meesho", ["meesho.com"]], ["swiggy", ["swiggy.com"]],
  ["zomato", ["zomato.com"]], ["makemytrip", ["makemytrip.com"]],
  ["irctc", ["irctc.co.in"]], ["uidai", ["uidai.gov.in"]],
  // big tech / social / dev tools (v9)
  ["youtube", ["youtube.com"]], ["twitter", ["twitter.com"]],
  ["tiktok", ["tiktok.com"]], ["snapchat", ["snapchat.com"]],
  ["telegram", ["telegram.org"]], ["discord", ["discord.com", "discord.gg"]],
  ["reddit", ["reddit.com"]], ["pinterest", ["pinterest.com"]],
  ["twitch", ["twitch.tv"]], ["spotify", ["spotify.com"]],
  ["figma", ["figma.com"]], ["canva", ["canva.com"]],
  ["shopify", ["shopify.com"]], ["godaddy", ["godaddy.com"]],
  ["namecheap", ["namecheap.com"]], ["cloudflare", ["cloudflare.com"]],
  ["digitalocean", ["digitalocean.com"]], ["heroku", ["heroku.com"]],
  ["vercel", ["vercel.com"]], ["netlify", ["netlify.com"]],
  ["gitlab", ["gitlab.com"]], ["bitbucket", ["bitbucket.org"]],
  ["docker", ["docker.com"]], ["npmjs", ["npmjs.com"]],
  ["pypi", ["pypi.org"]], ["stackoverflow", ["stackoverflow.com"]],
  ["wikipedia", ["wikipedia.org"]], ["mozilla", ["mozilla.org"]],
  ["firefox", ["firefox.com", "mozilla.org"]], ["samsung", ["samsung.com"]],
  ["huawei", ["huawei.com"]], ["xiaomi", ["xiaomi.com"]],
  ["dell", ["dell.com"]], ["lenovo", ["lenovo.com"]],
  ["intel", ["intel.com"]], ["nvidia", ["nvidia.com"]],
  ["cisco", ["cisco.com"]], ["salesforce", ["salesforce.com"]],
  ["servicenow", ["servicenow.com"]], ["workday", ["workday.com"]],
  ["atlassian", ["atlassian.com"]], ["zendesk", ["zendesk.com"]],
  ["hubspot", ["hubspot.com"]], ["mailchimp", ["mailchimp.com"]],
  ["twilio", ["twilio.com"]],
  // commerce / travel / delivery / media (v9)
  ["airbnb", ["airbnb.com"]], ["expedia", ["expedia.com"]],
  ["uber", ["uber.com"]], ["lyft", ["lyft.com"]],
  ["doordash", ["doordash.com"]], ["grubhub", ["grubhub.com"]],
  ["ebay", ["ebay.com"]], ["etsy", ["etsy.com"]],
  ["walmart", ["walmart.com"]], ["bestbuy", ["bestbuy.com"]],
  ["costco", ["costco.com"]], ["homedepot", ["homedepot.com"]],
  ["ikea", ["ikea.com"]], ["nike", ["nike.com"]],
  ["adidas", ["adidas.com"]], ["zara", ["zara.com"]],
  ["shein", ["shein.com"]], ["aliexpress", ["aliexpress.com"]],
  ["alibaba", ["alibaba.com"]], ["taobao", ["taobao.com"]],
  ["tmall", ["tmall.com"]], ["audible", ["audible.com"]],
  ["primevideo", ["primevideo.com"]], ["nytimes", ["nytimes.com"]],
  // gaming (v9)
  ["roblox", ["roblox.com"]], ["minecraft", ["minecraft.net"]],
  ["epicgames", ["epicgames.com"]], ["fortnite", ["fortnite.com"]],
  ["playstation", ["playstation.com"]], ["xbox", ["xbox.com"]],
  ["nintendo", ["nintendo.com"]], ["riotgames", ["riotgames.com"]],
  ["blizzard", ["blizzard.com"]], ["ubisoft", ["ubisoft.com"]],
  // AI / delivery / postal (v9)
  ["chatgpt", ["chatgpt.com", "openai.com"]], ["perplexity", ["perplexity.ai"]],
  ["huggingface", ["huggingface.co"]], ["midjourney", ["midjourney.com"]],
  ["elevenlabs", ["elevenlabs.io"]], ["usps", ["usps.com"]],
  ["fedex", ["fedex.com"]], ["royalmail", ["royalmail.com"]],
  ["hmrc", ["hmrc.gov.uk"]],
];
export const LOOKALIKE_BRANDS = BRANDS;
export const LOOKALIKE_BRAND_COUNT = BRANDS.length;
// Common English words / legit labels that sit 1 edit from a brand
// (canvas~canva, sigma~figma, switch~twitch, tomato~zomato...).
// Recorded as info, never flagged as a typosquat on that basis alone.
const COMMON_WORD_NEAR_BRAND = new Set(["canvas", "sigma", "switch", "docket",
  "disco", "venom", "grow", "strive", "revolt", "monza", "lloyd", "solano",
  "inter", "sheik", "discard", "tomato", "mantra", "kotaku", "stream"]);
const LURE_WORDS = new Set(["login", "signin", "sign", "secure", "security", "verify",
  "verification", "account", "accounts", "support", "help", "wallet", "update",
  "confirm", "auth", "billing", "service", "services", "online", "app", "official",
  "recovery", "unlock", "alert", "center", "centre", "team", "desk",
  // v9: crypto/payment lure vocabulary
  "airdrop", "claim", "mint", "bonus", "reward", "rewards", "giveaway", "free",
  "connect", "dapp", "defi", "staking", "stake", "swap", "bridge", "exchange",
  "trade", "trading", "invest", "profit", "earn", "promo", "discount", "coupon",
  "refund", "payment", "pay", "checkout", "invoice", "tax", "rebate", "prize",
  "winner", "lottery", "casino", "bet", "betting", "clone", "gift", "kyc"]);
const CONFUSABLES = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
  "у": "y", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
  "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t",
  "χ": "x", "μ": "u", "ω": "w", "ß": "ss", "ı": "i", "ℓ": "l" };
const TWO_LEVEL_SUFFIXES = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au",
  "net.au", "org.au", "co.in", "com.in", "net.in", "org.in", "com.br", "co.jp",
  "co.kr", "com.cn", "com.tw", "co.za", "com.mx", "co.nz", "com.sg", "com.hk",
  "co.id", "com.ar", "com.co", "com.pe", "com.vn", "com.ph", "com.my", "com.tr",
  "gov.in", "ac.in", "edu.in", "gov.au", "edu.au", "gov.br", "gov.cn",
  "gov.hk", "gov.sg", "gov.za", "gov.nz", "gov.my", "gov.ph", "gov.vn",
  "gov.tr", "gov.ar", "gov.co", "gov.pe", "gov.mx", "gov.id", "gov.tw",
  "go.jp", "ac.jp", "or.jp", "ne.jp", "ac.kr", "or.kr", "ac.nz"]);
export function registrableDomain(host) {
  const h = normHost(host).replace(/^\[|\]$/g, "");
  if (!h || net.isIP(h)) return h;
  const labels = h.split(".").filter(Boolean);
  if (labels.length <= 2) return h;
  return labels.slice(TWO_LEVEL_SUFFIXES.has(labels.slice(-2).join(".")) ? -3 : -2).join(".");
}
const skeletonOf = (label) => {
  let s = "";
  for (const ch of String(label).toLowerCase().normalize("NFKC")) {
    if (CONFUSABLES[ch]) { s += CONFUSABLES[ch]; continue; }
    if (ch >= "ａ" && ch <= "ｚ") { s += String.fromCharCode(ch.charCodeAt(0) - 0xfee0); continue; }
    if (ch >= "０" && ch <= "９") { s += String.fromCharCode(ch.charCodeAt(0) - 0xfee0); continue; }
    s += ch;
  }
  return s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
    .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t")
    .replace(/rn/g, "m").replace(/vv/g, "w").replace(/[^a-z]/g, "");
};
function editDistanceCapped(a, b, cap) {
  if (Math.abs(a.length - b.length) > cap) return cap + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]; let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      rowMin = Math.min(rowMin, cur[j]);
    }
    if (rowMin > cap) return cap + 1;
    prev = cur;
  }
  return prev[b.length];
}
export function analyzeLookalike(rawHost) {
  const host = normHost(String(rawHost || "").replace(/^https?:\/\//i, "").split("/")[0].split(":")[0]);
  const unicodeHost = (() => { try { return domainToUnicode(host); } catch { return host; } })();
  const isPunycode = host.split(".").some((l) => l.startsWith("xn--"));
  const base = { host, unicodeHost, isPunycode,
    registrableDomain: registrableDomain(host),
    brandCorpusSize: LOOKALIKE_BRAND_COUNT };
  if (!host || net.isIP(host.replace(/^\[|\]$/g, "")))
    return { ...base, status: "no_lookalike_found", brandMatch: null, official: false,
      confusables: [], findings: [],
      meaning: "IP-literal host; lookalike check not applicable — that is NOT proof of safety" };
  const unicodeLabels = unicodeHost.split(".").filter(Boolean);
  const confusables = [...new Set([...unicodeHost].filter((c) => CONFUSABLES[c]))];
  const findings = [];
  const add = (severity, kind, detail, brand = null) =>
    findings.push({ severity, kind, detail, ...(brand ? { brand } : {}) });
  const reg = base.registrableDomain;
  const regLabels = reg.split(".");
  const sldUnicode = unicodeLabels[unicodeLabels.length - regLabels.length] || "";
  const sldSkeleton = skeletonOf(sldUnicode);
  const tld = regLabels[regLabels.length - 1];
  const subLabels = unicodeLabels.slice(0, unicodeLabels.length - regLabels.length);
  let brandMatch = null, official = false;
  for (const [brand, officials] of BRANDS) {
    if (officials.includes(reg)) { official = true; brandMatch = brand; break; }
  }
  if (!official) {
    for (const [brand] of BRANDS) {
      const bskel = skeletonOf(brand); // brand side skeletonized too (midjourney rn->m)
      const tokens = sldUnicode.toLowerCase().split("-").filter(Boolean).map(skeletonOf);
      const bare = sldSkeleton;
      if (bare === bskel) {
        if (sldUnicode.toLowerCase() === brand && /^[a-z]{2}$/.test(tld))
          official = true, brandMatch = brand; // brand ccTLD pattern (google.de)
        else add("high", "brand_exact_wrong_domain",
          `domain label reads exactly "${brand}" (skeleton of "${sldUnicode}") but ${reg} is not an official ${brand} domain`, brand),
          brandMatch = brand;
        continue;
      }
      if (tokens.includes(bskel)) {
        const lure = tokens.some((t) => LURE_WORDS.has(t));
        add(lure ? "high" : "medium", "brand_token_in_domain",
          `domain label "${sldUnicode}" contains brand token "${brand}"${lure ? " with a lure word (login/secure/verify-style)" : ""} but ${reg} is not official`, brand);
        brandMatch = brandMatch || brand; continue;
      }
      if ((bare.startsWith(bskel) || bare.endsWith(bskel)) && bare.length > bskel.length) {
        const rest = bare.startsWith(bskel) ? bare.slice(bskel.length) : bare.slice(0, -bskel.length);
        const lure = [...LURE_WORDS].some((w) => rest === w || rest.startsWith(w) || rest.endsWith(w));
        // v9 FP guard: a long innocent embedding (pineapple~apple,
        // acknowledger~ledger) is info only; lure embeddings stay high
        // and short brand+tail embeddings (paypalxyz) stay medium.
        const severity = lure ? "high"
          : (bskel.length >= 6 && rest.length <= 4) ? "medium" : "info";
        add(severity, "brand_embedded_in_domain",
          `domain label "${sldUnicode}" embeds brand "${brand}"${lure ? " with a lure word" : ""} but ${reg} is not official`, brand);
        if (severity !== "info") brandMatch = brandMatch || brand;
        continue;
      }
      if (bskel.length >= 5 && bare.length >= 4) {
        const d = editDistanceCapped(bare, bskel, 2);
        if (d === 1 && (COMMON_WORD_NEAR_BRAND.has(bare) ||
            bare === bskel + "s" || bskel === bare + "s")) {
          add("info", "brand_near_common_word",
            `domain label "${sldUnicode}" is a common word/plural 1 edit from brand "${brand}"; not flagged as a typosquat on that basis alone`, brand);
          continue;
        }
        if (d === 1) { add("high", "brand_typosquat",
          `domain label "${sldUnicode}" is 1 edit from brand "${brand}" but ${reg} is not official`, brand);
          brandMatch = brandMatch || brand; continue; }
        if (d === 2 && bskel.length >= 9) { add("medium", "brand_near_typosquat",
          `domain label "${sldUnicode}" is 2 edits from brand "${brand}" but ${reg} is not official`, brand);
          brandMatch = brandMatch || brand; continue; }
      }
      // Brand impersonation in a subdomain of a non-official domain,
      // e.g. paypal.com.evil.example or login.paypal.evil.example.
      const subSkeletons = subLabels.map(skeletonOf);
      const subTokens = subLabels.flatMap((l) => l.toLowerCase().split("-").filter(Boolean).map(skeletonOf));
      if (subSkeletons.includes(bskel) || subTokens.includes(bskel)) {
        const lure = subTokens.some((t) => LURE_WORDS.has(t)) ||
          subLabels.some((l) => ["com", "net", "org", "io"].includes(l.toLowerCase()));
        add(lure ? "high" : "medium", "brand_in_subdomain",
          `subdomain of ${host} impersonates brand "${brand}" on non-official domain ${reg}`, brand);
        brandMatch = brandMatch || brand;
      }
    }
  }
  const hasLatin = /[a-z]/i.test(unicodeHost);
  const hasCyrillicOrGreek = /[\u0370-\u03ff\u0400-\u04ff]/.test(unicodeHost);
  if (confusables.length)
    add("medium", "confusable_characters",
      `host contains lookalike character(s) ${confusables.join(" ")} that render like Latin letters (unicode host: ${unicodeHost})`);
  if (hasLatin && hasCyrillicOrGreek)
    add("medium", "mixed_script",
      `host mixes Latin with Cyrillic/Greek script (unicode host: ${unicodeHost}) — classic homograph pattern`);
  if (isPunycode && !findings.length)
    add("info", "punycode_idn",
      `punycode/internationalised domain (unicode host: ${unicodeHost}); no brand lookalike found`);
  const status = findings.some((f) => f.severity === "high") ? "lookalike"
    : findings.some((f) => f.severity === "medium") ? "homograph_risk"
    : "no_lookalike_found";
  const sevRank = { high: 0, medium: 1, info: 2 };
  const cappedFindings = [...findings]
    .sort((a, b) => sevRank[a.severity] - sevRank[b.severity]).slice(0, 12);
  return { ...base, status, brandMatch, official, confusables,
    findings: cappedFindings,
    meaning: status === "lookalike"
      ? "host looks like a brand impersonation/typosquat — verify the exact official domain before opening, connecting a wallet, or paying"
      : status === "homograph_risk"
        ? "host has homograph/lookalike risk signals — verify the exact domain character by character"
        : official
          ? `registrable domain matches the curated official domain for this brand (${LOOKALIKE_BRAND_COUNT}-brand list; still not a safety guarantee)`
          : `no brand lookalike found by the curated ${LOOKALIKE_BRAND_COUNT}-brand list + skeleton heuristics — that is NOT proof of legitimacy` };
}
export function analyzeLookalikeHosts(hosts) {
  const perHost = [...new Set((hosts || []).map(normHost).filter(Boolean))]
    .map((h) => analyzeLookalike(h));
  const rank = { lookalike: 2, homograph_risk: 1, no_lookalike_found: 0 };
  const worst = perHost.sort((a, b) => rank[b.status] - rank[a.status])[0] ||
    analyzeLookalike("");
  return { ...worst, checkedHosts: perHost.map((x) => x.host),
    ...(perHost.length > 1 ? { perHost } : {}) };
}

// --- TLS certificate check (v8, chain details v9, node:tls, no deps) ---
// Connects to the already-SSRF-validated final https host (never a
// blocklisted host — caller checks first), reads the peer certificate
// with rejectUnauthorized:false so expired/self-signed certs can be
// REPORTED instead of just failing the fetch, and reports authorized /
// authorizationError honestly. v9 also reports the certificate chain
// as presented by the server (leaf -> intermediates -> root if sent,
// capped at 6, loop-guarded), cipher and ALPN. Chain presentation is
// not revocation (OCSP/CRL) or CT-log verification — neither is
// checked, and the output says so. Failure/timeout = unknown, never safe.
export function extractTlsChain(cert, cap = 6) {
  const chain = [], seen = new Set();
  let cur = cert;
  while (cur && chain.length < cap) {
    const fp = cur.fingerprint256 || cur.fingerprint || null;
    if (fp && seen.has(fp)) break; // self-signed root loops to itself
    if (fp) seen.add(fp);
    chain.push(cur);
    const next = cur.issuerCertificate;
    if (!next || next === cur) break;
    cur = next;
  }
  return chain;
}
const summarizeChainCert = (c, depth, now) => {
  const validTo = c.valid_to ? new Date(c.valid_to) : null;
  return { depth,
    subject: c.subject?.CN || c.subject?.O || null,
    issuer: [c.issuer?.O, c.issuer?.CN].filter(Boolean).join(" / ") || null,
    validFrom: c.valid_from ? new Date(c.valid_from).toISOString() : null,
    validTo: validTo && !Number.isNaN(validTo.getTime()) ? validTo.toISOString() : null,
    expired: validTo ? validTo.getTime() <= now : null,
    fingerprint256: c.fingerprint256 || null,
    selfSigned: Boolean(c.issuer && c.subject &&
      JSON.stringify(c.issuer) === JSON.stringify(c.subject)) };
};
export function analyzeTlsCert({ host, port = 443, authorized, authorizationError,
    cert, chain = null, cipher = null, alpnProtocol = null,
    protocol = null, now = Date.now() }) {
  if (!cert || !cert.valid_to)
    return { status: "unknown", host, port, authorized: Boolean(authorized),
      error: "no peer certificate returned — TLS status UNKNOWN, not safe" };
  const validFrom = new Date(cert.valid_from), validTo = new Date(cert.valid_to);
  const daysRemaining = Math.floor((validTo.getTime() - now) / 86400000);
  const issuer = [cert.issuer?.O, cert.issuer?.CN].filter(Boolean).join(" / ") || null;
  const subject = cert.subject?.CN || null;
  const expired = validTo.getTime() <= now;
  const notYetValid = validFrom.getTime() > now;
  const status = expired ? "expired" : notYetValid ? "not_yet_valid"
    : !authorized ? "untrusted" : daysRemaining <= 14 ? "expiring_soon" : "valid";
  const presented = Array.isArray(chain) && chain.length ? chain.slice(0, 6) : [cert];
  const chainSummary = presented.map((c, i) => summarizeChainCert(c, i, now));
  return { status, host, port, authorized: Boolean(authorized),
    ...(authorizationError ? { authorizationError: String(authorizationError) } : {}),
    issuer, subject,
    selfSignedHeuristic: Boolean(issuer && subject &&
      JSON.stringify(cert.issuer) === JSON.stringify(cert.subject)),
    validFrom: validFrom.toISOString(), validTo: validTo.toISOString(),
    daysRemaining, fingerprint256: cert.fingerprint256 || null,
    subjectAltName: cert.subjectaltname || null, protocol,
    chain: chainSummary, chainLength: chainSummary.length,
    chainPresentedByServer: Array.isArray(chain) && chain.length > 1,
    chainEndsSelfSigned: Boolean(chainSummary[chainSummary.length - 1]?.selfSigned),
    chainNote: "chain as presented by the server in this single probe; revocation (OCSP/CRL) and certificate-transparency logs are NOT checked",
    ...(cipher ? { cipher: typeof cipher === "string" ? { name: cipher }
      : { name: cipher.name || null, version: cipher.version || null } } : {}),
    ...(alpnProtocol ? { alpnProtocol } : {}),
    meaning: status === "valid"
      ? "certificate chain validated for this host and not expiring within 14 days — a valid cert alone is NOT proof the site is legitimate"
      : status === "expiring_soon"
        ? `certificate expires in ${daysRemaining} day(s) — renewal risk, verify before paying`
        : `certificate problem (${status}) — do not pay or enter credentials until verified` };
}
export async function checkTlsCertificate(rawUrl, opts = {}) {
  let u;
  try { u = new URL(rawUrl); } catch { return { status: "unknown", host: null,
    error: "invalid URL — TLS status UNKNOWN, not safe" }; }
  const host = normHost(u.hostname);
  if (u.protocol !== "https:")
    return { status: "not_applicable_http", host, port: Number(u.port) || 80,
      meaning: "final URL is plain http — no TLS encryption; do not pay or enter credentials over http" };
  const port = Number(u.port) || 443;
  if (host === "localhost" || (net.isIP(host) && isPrivateIp(host)))
    return { status: "unknown", host, port,
      error: "private/local host not probed — TLS status UNKNOWN, not safe" };
  const timeoutMs = opts.tlsTimeoutMs ?? 4000;
  try {
    const r = opts.tlsConnectImpl
      ? await opts.tlsConnectImpl(host, port, timeoutMs)
      : await new Promise((resolve, reject) => {
          const socket = tls.connect({ host, port, servername: net.isIP(host) ? undefined : host,
            rejectUnauthorized: false, timeout: timeoutMs }, () => {
            const detailed = socket.getPeerCertificate(true);
            const out = { authorized: socket.authorized,
              authorizationError: socket.authorizationError
                ? String(socket.authorizationError.message || socket.authorizationError) : null,
              cert: detailed,
              chain: extractTlsChain(detailed),
              cipher: (() => { try { return socket.getCipher(); } catch { return null; } })(),
              alpnProtocol: socket.alpnProtocol || null,
              protocol: socket.getProtocol() };
            socket.end(); socket.destroy(); resolve(out);
          });
          socket.on("timeout", () => { socket.destroy(); reject(new Error(`TLS connect timed out after ${timeoutMs}ms`)); });
          socket.on("error", (e) => { socket.destroy(); reject(e); });
        });
    return analyzeTlsCert({ host, port, now: opts.now ?? Date.now(), ...r });
  } catch (e) {
    return { status: "unknown", host, port,
      error: `TLS probe failed: ${String(e.message || e)} — TLS status UNKNOWN, not safe` };
  }
}

// --- RDAP domain-age check (v8, public RDAP, no deps) ---
// IANA bootstrap (data.iana.org/rdap/dns.json, cached 24h) maps the TLD
// to its registry RDAP server; the registry is queried directly
// (rdap.org itself Cloudflare-blocks some clients — live-checked
// 31 Dec 2026 — so it is only a fallback). Only the registrable domain
// is sent. Timeout 4s, body capped. Any failure/404/no registration
// event = unknown, never safe. Age is the registrable domain's age;
// a subdomain's own age is not known from RDAP.
const RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
let rdapBootstrapCache = null; // {map:Map, fetchedAt}
let rdapBootstrapInflight = null;
const domainAgeCache = new Map(); // domain -> {result, fetchedAt}
export function resetDomainAgeCache() {
  rdapBootstrapCache = null; rdapBootstrapInflight = null; domainAgeCache.clear();
}
async function loadRdapBootstrap(fetchImpl, now) {
  if (rdapBootstrapCache && now - rdapBootstrapCache.fetchedAt < 24 * 60 * 60 * 1000)
    return rdapBootstrapCache.map;
  if (!rdapBootstrapInflight) {
    rdapBootstrapInflight = fetchCappedText(fetchImpl, RDAP_BOOTSTRAP_URL,
        2 * 1024 * 1024, 4000, "GabbarAuditBot/0.1 (AI agent; x402 rdap domain-age lookup)")
      .then((text) => {
        const j = JSON.parse(text);
        const map = new Map();
        for (const [tlds, urls] of j.services || [])
          for (const t of tlds) map.set(String(t).toLowerCase(), urls);
        if (!map.size) throw new Error("RDAP bootstrap shape unexpected");
        rdapBootstrapCache = { map, fetchedAt: Date.now() };
        return map;
      })
      .finally(() => { rdapBootstrapInflight = null; });
  }
  return rdapBootstrapInflight;
}
export function parseRdapDomain(json, domain, now = Date.now()) {
  const events = Array.isArray(json?.events) ? json.events : [];
  const reg = events.find((e) => e.eventAction === "registration")?.eventDate;
  const exp = events.find((e) => e.eventAction === "expiration")?.eventDate;
  if (!reg || Number.isNaN(Date.parse(reg)))
    return { status: "unknown", domain,
      error: "RDAP record has no registration date — domain age UNKNOWN, not safe" };
  const registrarEntity = (json.entities || []).find((e) =>
    Array.isArray(e.roles) && e.roles.includes("registrar"));
  const fn = registrarEntity?.vcardArray?.[1]?.find((x) => x[0] === "fn")?.[3] || null;
  const ageDays = Math.floor((now - Date.parse(reg)) / 86400000);
  return { status: "known", domain, registeredAt: new Date(reg).toISOString(),
    ...(exp && !Number.isNaN(Date.parse(exp)) ? { expiresAt: new Date(exp).toISOString() } : {}),
    ageDays, ageYears: Math.round((ageDays / 365.25) * 10) / 10,
    registrar: fn, domainStatus: Array.isArray(json.status) ? json.status : [],
    meaning: ageDays < 30
      ? `domain registered only ${ageDays} day(s) ago — brand-new domains are a common phishing signal; verify before paying`
      : ageDays < 180
        ? `domain is ${ageDays} days old (under 6 months) — young domain, verify before paying`
        : `domain registered ${ageDays} days ago — age alone is NOT proof of legitimacy` };
}
export async function checkDomainAge(rawHost, opts = {}) {
  const host = normHost(rawHost);
  const domain = registrableDomain(host);
  const fetchImpl = opts.rdapFetchImpl || fetch;
  const now = opts.now ?? Date.now();
  if (!domain || net.isIP(domain))
    return { status: "unknown", host, domain: domain || null,
      error: "IP-literal host has no registrable domain — domain age UNKNOWN, not safe" };
  const cached = domainAgeCache.get(domain);
  if (!opts.noCache && cached && now - cached.fetchedAt < 24 * 60 * 60 * 1000)
    return { ...cached.result, host, cached: true };
  const unknown = (error) => ({ status: "unknown", host, domain,
    error: `${error} — domain age UNKNOWN, not safe` });
  let queryUrl = null, source = null;
  try {
    const map = await loadRdapBootstrap(fetchImpl, now);
    const urls = map.get(domain.split(".").pop()) || [];
    const base = urls.find((x) => x.startsWith("https://")) || urls[0];
    if (base) { queryUrl = `${base.replace(/\/?$/, "/")}domain/${encodeURIComponent(domain)}`;
      source = base; }
  } catch { /* fall through to rdap.org fallback */ }
  if (!queryUrl) { queryUrl = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
    source = "https://rdap.org/"; }
  let result;
  try {
    const text = await fetchCappedText(fetchImpl, queryUrl, 512 * 1024,
      opts.rdapTimeoutMs ?? 4000,
      "GabbarAuditBot/0.1 (AI agent; x402 rdap domain-age lookup)");
    result = { ...parseRdapDomain(JSON.parse(text), domain, now), source };
  } catch (e) {
    result = unknown(`RDAP lookup failed (${String(e.message || e)})`);
  }
  result = { ...result, host, isSubdomain: host !== domain };
  if (domainAgeCache.size >= 500) domainAgeCache.delete(domainAgeCache.keys().next().value);
  domainAgeCache.set(domain, { result, fetchedAt: now });
  return result;
}


// --- Domain / email authentication (v12, inside trust-verdict) ---
// Lane gap: domain-trust sellers grade SPF/DMARC; v11 had no email-auth
// signal. DNS-only (TXT/MX/CAA on the registrable domain), no fetch of the
// target, resolver injectable for tests. ENOTFOUND/ENODATA = positively
// absent (known); any other DNS failure = unknown, never "absent".
// DKIM is selector-dependent and deliberately not claimed.
export function analyzeDomainAuth({ domain, txt = [], dmarcTxt = [], mx = [], caa = [] }) {
  const flat = (rows) => rows.map((r) => Array.isArray(r) ? r.join("") : String(r));
  const spfRecords = flat(txt).filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const spf = spfRecords.length === 0 ? { present: false, record: null, allQualifier: null, valid: false }
    : { present: true, record: spfRecords[0],
        allQualifier: (spfRecords[0].match(/([+\-~?])all\b/i) || [])[1] || null,
        valid: spfRecords.length === 1 };
  const dmarcRecords = flat(dmarcTxt).filter((t) => /^v=DMARC1(\s|;|$)/i.test(t.trim()));
  const tag = (rec, k) => (rec?.match(new RegExp("(?:^|;)\\s*" + k + "\\s*=\\s*([^;]+)", "i")) || [])[1]?.trim().toLowerCase() || null;
  const dmarc = dmarcRecords.length === 0 ? { present: false, record: null, policy: null, pct: null, rua: false }
    : { present: true, record: dmarcRecords[0], policy: tag(dmarcRecords[0], "p"),
        pct: tag(dmarcRecords[0], "pct") ? Number(tag(dmarcRecords[0], "pct")) : 100,
        rua: Boolean(tag(dmarcRecords[0], "rua")) };
  const nullMx = mx.length === 1 && (mx[0].exchange === "." || mx[0].exchange === "");
  const mxInfo = { present: mx.length > 0 && !nullMx, nullMx,
    hosts: mx.map((m) => m.exchange).filter(Boolean).slice(0, 5) };
  const caaInfo = { present: caa.length > 0,
    issue: caa.filter((c) => c.issue).map((c) => c.issue),
    issuewild: caa.filter((c) => c.issuewild).map((c) => c.issuewild),
    iodef: caa.filter((c) => c.iodef).map((c) => c.iodef) };
  const issues = [], fixes = [];
  if (!spf.present) { issues.push("no SPF record — domain can be spoofed as mail sender"); fixes.push(`Publish SPF TXT on ${domain}: v=spf1 include:<your mail provider> -all`); }
  else if (!spf.valid) { issues.push("multiple SPF records (invalid per RFC 7208)"); fixes.push("Merge SPF into exactly one v=spf1 TXT record."); }
  else if (spf.allQualifier === "+" || spf.allQualifier === "?") { issues.push(`SPF ends ${spf.allQualifier}all — anyone may send as this domain`); fixes.push("Change SPF ending to -all (hard fail) or ~all (soft fail)."); }
  else if (!spf.allQualifier) issues.push("SPF has no all mechanism");
  if (!dmarc.present) { issues.push("no DMARC record at _dmarc." + domain); fixes.push(`Publish DMARC TXT at _dmarc.${domain}: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`); }
  else if (dmarc.policy === "none") { issues.push("DMARC p=none (monitor only, no enforcement)"); fixes.push("Move DMARC from p=none to p=quarantine then p=reject."); }
  if (!mxInfo.present && !nullMx) issues.push("no MX records (domain receives no mail — normal for non-mail domains)");
  if (!caaInfo.present) { issues.push("no CAA records — any CA may issue certificates for this domain"); fixes.push(`Add CAA issue record on ${domain} naming your certificate authority.`); }
  // Deterministic 0-100: SPF 30, DMARC 40, MX/null-MX declared 10, CAA 20.
  let score = 0;
  if (spf.present && spf.valid && (spf.allQualifier === "-" || spf.allQualifier === "~")) score += 30;
  else if (spf.present) score += 10;
  if (dmarc.present && (dmarc.policy === "reject" || dmarc.policy === "quarantine")) score += 40;
  else if (dmarc.present) score += 15;
  if (mxInfo.present || nullMx) score += 10;
  if (caaInfo.present) score += 20;
  return { status: "known", domain, score, spf, dmarc, mx: mxInfo, caa: caaInfo,
    dkim: { checked: false, reason: "DKIM needs a provider selector; not claimed" },
    issues, fixes,
    meaning: "Email/domain-auth posture only; strong SPF/DMARC does not prove the site is legitimate, absence is a spoofing-risk signal." };
}
export async function checkDomainAuth(rawHost, opts = {}) {
  const host = normHost(rawHost);
  const domain = registrableDomain(host);
  if (!domain || net.isIP(domain))
    return { status: "unknown", host, domain: domain || null,
      error: "IP-literal host has no registrable domain — domain-auth UNKNOWN, not safe" };
  const resolver = opts.dnsResolver || dns;
  const timeoutMs = opts.dnsTimeoutMs ?? 3000;
  const query = async (fn, name) => {
    let timer;
    try {
      return await Promise.race([fn.call(resolver, name),
        new Promise((_, rej) => { timer = setTimeout(() => rej(Object.assign(new Error("DNS timeout"), { code: "ETIMEOUT" })), timeoutMs); })]);
    } catch (e) {
      if (e.code === "ENOTFOUND" || e.code === "ENODATA") return [];
      throw e;
    } finally { clearTimeout(timer); }
  };
  try {
    const [txt, dmarcTxt, mx, caa] = await Promise.all([
      query(resolver.resolveTxt, domain),
      query(resolver.resolveTxt, `_dmarc.${domain}`),
      query(resolver.resolveMx, domain),
      query(resolver.resolveCaa, domain),
    ]);
    return { ...analyzeDomainAuth({ domain, txt, dmarcTxt, mx, caa }), host };
  } catch (e) {
    return { status: "unknown", host, domain,
      error: `DNS domain-auth lookup failed (${e.code || e.message}) — domain-auth UNKNOWN, not absent, not safe` };
  }
}

export function combineTrustVerdict(agentReady, safety = null) {
  const p = agentReady.parts;
  const phishing = safety?.phishing || { status: "unknown", listed: [], checkedHosts: [],
    source: PHISHING_SOURCE.name, sourceUrl: PHISHING_SOURCE.url, sources: [],
    error: "blocklist not checked in this call — phishing status UNKNOWN, not safe" };
  const redirectChain = safety?.redirectChain ?? agentReady.redirectChain ?? [];
  const redirectHops = safety?.redirectHops ?? agentReady.redirectHops ?? redirectChain.length;
  const requestedUrl = safety?.requestedUrl ?? agentReady.requestedUrl ?? agentReady.url;
  const crossHostRedirect = safety?.crossHostRedirect ?? agentReady.crossHostRedirect ??
    Boolean(requestedUrl && agentReady.url &&
      new URL(requestedUrl).hostname !== new URL(agentReady.url).hostname);
  const lookalike = safety?.lookalike ||
    analyzeLookalikeHosts([new URL(requestedUrl).hostname, new URL(agentReady.url).hostname]);
  const tlsInfo = safety?.tls || { status: "unknown", host: new URL(agentReady.url).hostname,
    error: "TLS not checked in this call — TLS status UNKNOWN, not safe" };
  const domainAuth = safety?.domainAuth || { status: "unknown",
    domain: registrableDomain(new URL(agentReady.url).hostname),
    error: "domain-auth not checked in this call — SPF/DMARC UNKNOWN, not safe" };
  const domainAge = safety?.domainAge || { status: "unknown",
    host: new URL(agentReady.url).hostname,
    domain: registrableDomain(new URL(agentReady.url).hostname),
    error: "domain age not checked in this call — domain age UNKNOWN, not safe" };
  const baseScore = Math.round((p.headers.score * 2 + p.meta.score + p.llms.score + p.robots.score) / 5);
  let score = baseScore;
  const reasons = [
    `security headers ${p.headers.score}/100 (grade ${p.headers.grade || "?"})`,
    `meta/identity ${p.meta.score}/100`, `llms.txt ${p.llms.score}/100`,
    `robots AI-crawler access ${p.robots.score}/100`,
  ];
  if (phishing.status === "listed") {
    score = 0;
    reasons.unshift(`PHISHING BLOCKLIST HIT: ${phishing.listed.map((x) => `${x.host} (entry ${x.matchedEntry}${x.source ? ` on ${x.source}` : ""})`).join(", ")}`);
  } else if (phishing.status === "not_listed") {
    reasons.push(`not in checked blocklists (${phishing.source}; ${phishing.entries} entries) — absence is not proof of safety`);
  } else {
    score = Math.min(score, 74);
    reasons.push(`phishing blocklist UNKNOWN (${phishing.error || "lookup failed"}) — verdict capped at CAUTION, never SAFE`);
  }
  if (phishing.status !== "listed") {
    if (lookalike.status === "lookalike") {
      score = Math.min(score, 39);
      reasons.unshift(`LOOKALIKE: ${lookalike.findings.filter((f) => f.severity === "high").map((f) => f.detail).join("; ")}`);
    } else if (lookalike.status === "homograph_risk") {
      score = Math.min(Math.max(0, score - 10), 74);
      reasons.push(`homograph/lookalike risk: ${lookalike.findings.filter((f) => f.severity === "medium").map((f) => f.detail).join("; ")}`);
    } else {
      reasons.push(`no brand lookalike found for ${lookalike.host} (curated ${LOOKALIKE_BRAND_COUNT}-brand list + confusable skeleton) — not proof of legitimacy`);
    }
    if (["expired", "not_yet_valid", "untrusted"].includes(tlsInfo.status)) {
      score = Math.min(score, 39);
      reasons.unshift(`TLS PROBLEM (${tlsInfo.status}): issuer ${tlsInfo.issuer || "unknown"}, valid to ${tlsInfo.validTo || "unknown"}${tlsInfo.authorizationError ? `, ${tlsInfo.authorizationError}` : ""}`);
    } else if (tlsInfo.status === "expiring_soon") {
      score = Math.min(Math.max(0, score - 10), 74);
      reasons.push(`TLS certificate expires in ${tlsInfo.daysRemaining} day(s) (issuer ${tlsInfo.issuer || "unknown"})`);
    } else if (tlsInfo.status === "valid") {
      reasons.push(`TLS valid for ${tlsInfo.host}: issuer ${tlsInfo.issuer || "unknown"}, expires ${tlsInfo.validTo} (${tlsInfo.daysRemaining} days)${tlsInfo.chainLength ? `, presented chain length ${tlsInfo.chainLength}` : ""} — valid cert is not proof of legitimacy; revocation/CT not checked`);
    } else if (tlsInfo.status === "not_applicable_http") {
      score = Math.min(score, 74);
      reasons.push("final URL is plain http (no TLS) — do not pay or enter credentials over http");
    } else {
      score = Math.min(score, 74);
      reasons.push(`TLS UNKNOWN (${tlsInfo.error || "probe failed"}) — verdict capped at CAUTION, never SAFE`);
    }
    if (domainAge.status === "known" && domainAge.ageDays < 30) {
      score = Math.min(Math.max(0, score - 15), 59);
      reasons.push(`domain ${domainAge.domain} registered only ${domainAge.ageDays} day(s) ago (${domainAge.registeredAt}) — brand-new domain, common phishing signal`);
    } else if (domainAge.status === "known" && domainAge.ageDays < 180) {
      score = Math.max(0, score - 5);
      reasons.push(`domain ${domainAge.domain} is young: ${domainAge.ageDays} days old (registered ${domainAge.registeredAt})`);
    } else if (domainAge.status === "known") {
      reasons.push(`domain ${domainAge.domain} age ${domainAge.ageDays} days (registered ${domainAge.registeredAt}${domainAge.registrar ? `, registrar ${domainAge.registrar}` : ""}) — age alone is not proof of legitimacy`);
    } else {
      reasons.push(`domain age UNKNOWN (${domainAge.error || "RDAP lookup failed"}) — not proof of safety`);
    }
  }
  if (phishing.status !== "listed") {
    if (domainAuth.status === "known") {
      const spfWeak = domainAuth.spf?.present && (domainAuth.spf.allQualifier === "+" || domainAuth.spf.allQualifier === "?");
      if (!domainAuth.spf?.present && !domainAuth.dmarc?.present) {
        score = Math.max(0, score - 5);
        reasons.push(`no SPF and no DMARC on ${domainAuth.domain} — domain is spoofable as a mail sender (domain-auth ${domainAuth.score}/100)`);
      } else if (spfWeak) {
        score = Math.max(0, score - 5);
        reasons.push(`SPF ${domainAuth.spf.allQualifier}all on ${domainAuth.domain} — anyone may send mail as this domain (domain-auth ${domainAuth.score}/100)`);
      } else {
        reasons.push(`domain-auth ${domainAuth.score}/100 on ${domainAuth.domain}: SPF ${domainAuth.spf?.present ? domainAuth.spf.allQualifier + "all" : "absent"}, DMARC ${domainAuth.dmarc?.present ? "p=" + domainAuth.dmarc.policy : "absent"}, MX ${domainAuth.mx?.present ? "present" : domainAuth.mx?.nullMx ? "null-MX" : "absent"}, CAA ${domainAuth.caa?.present ? "present" : "absent"} — email-auth posture only, not proof of legitimacy`);
      }
    } else {
      reasons.push(`domain-auth UNKNOWN (${domainAuth.error || "DNS lookup failed"}) — not proof of safety`);
    }
  }
  if (redirectHops >= 2) { score = Math.max(0, score - 5); reasons.push(`${redirectHops} redirect hops before the final page`); }
  else reasons.push(`${redirectHops} redirect hop(s)`);
  if (crossHostRedirect) { score = Math.max(0, score - 5); reasons.push(`redirects cross-host: ${requestedUrl} -> ${agentReady.url}`); }
  const grade = gradeFor(score);
  const verdict = phishing.status === "listed"
    ? "DO_NOT_TRUST: phishing blocklist hit — do not open, connect or pay"
    : score >= 75 ? "TRUST: no blocklist hit and strong signals; cite/pay with normal care"
    : score >= 50 ? "CAUTION: verify manually before paying or citing"
    : "DO_NOT_TRUST_YET: weak security/agent signals, do not pay yet";
  return { check: "trust-verdict", url: agentReady.url, requestedUrl, score,
    riskScore: 100 - score, grade, verdict,
    safetyVerdict: phishing.status === "listed" ? "BLOCK"
      : phishing.status === "unknown" || score < 75 ? "CAUTION" : "NO_BLOCKLIST_HIT",
    payVerdict: phishing.status === "listed" || score < 50 ? "DO_NOT_PAY_YET"
      : score >= 75 ? "PAY_OK" : "VERIFY_FIRST",
    phishing, lookalike, tls: tlsInfo, domainAge, domainAuth,
    redirects: { hops: redirectHops, chain: redirectChain, crossHost: crossHostRedirect,
      requestedUrl, finalUrl: agentReady.url },
    reasons, parts: p, fixes: agentReady.fixes,
    scoring: weightedScoring("base = round((headers*2+meta+llms+robots)/5), then deterministic caps/deductions: blocklist hit = 0; phishing/TLS unknown or plain http caps at 74; lookalike or bad TLS caps at 39; homograph/expiring-soon -10 capped 74; domain <30d -15 capped 59, <180d -5; no SPF+no DMARC or SPF +all/?all -5; >=2 redirect hops -5; cross-host redirect -5 (see reasons for which fired)",
      { baseScore, headers: p.headers.score, headersWeight: 2, meta: p.meta.score,
        llms: p.llms.score, robots: p.robots.score, divisor: 5,
        phishingStatus: phishing.status, lookalikeStatus: lookalike.status,
        tlsStatus: tlsInfo.status, domainAgeStatus: domainAge.status,
        domainAuthStatus: domainAuth.status, domainAuthScore: domainAuth.score ?? null,
        redirectHops, crossHostRedirect }, score),
    note: "Signal + two phishing blocklists + lookalike/TLS/domain-age/domain-auth (SPF/DMARC/MX/CAA, DKIM not checked) checks only, not a guarantee of safety or legitimacy. not_listed and unknown are not SAFE." };
}
const blockedTrustResult = (parsed, phishing, extraReasons = []) => ({
  check: "trust-verdict", url: parsed.href, requestedUrl: parsed.href, score: 0, riskScore: 100,
  grade: "F", verdict: "DO_NOT_TRUST: phishing blocklist hit — do not open, connect or pay",
  safetyVerdict: "BLOCK", payVerdict: "DO_NOT_PAY_YET", phishing,
  lookalike: analyzeLookalike(parsed.hostname),
  tls: { status: "not_checked_blocklisted", host: normHost(parsed.hostname),
    meaning: "blocklisted host was not connected to — TLS not checked" },
  domainAge: { status: "not_checked_blocklisted", host: normHost(parsed.hostname),
    domain: registrableDomain(parsed.hostname),
    meaning: "blocklisted host was not looked up — domain age not checked" },
  domainAuth: { status: "not_checked_blocklisted", domain: registrableDomain(parsed.hostname),
    meaning: "blocklisted host was not looked up — domain-auth not checked" },
  redirects: { hops: 0, chain: [], crossHost: false, requestedUrl: parsed.href, finalUrl: null },
  reasons: [`PHISHING BLOCKLIST HIT: ${phishing.listed.map((x) => `${x.host} (entry ${x.matchedEntry}${x.source ? ` on ${x.source}` : ""})`).join(", ")}`,
    "listed host was not fetched", ...extraReasons],
  parts: null, fixes: ["Do not open this URL, connect a wallet, or pay it."],
  scoring: { method: "phishing blocklist hit forces score 0 / riskScore 100; listed host is never fetched, so no part scores exist",
    deterministic: true, components: { phishingStatus: "listed" }, score: 0 },
  note: "Signal + two phishing blocklists + lookalike/TLS/domain-age/domain-auth checks only, not a guarantee of safety or legitimacy. not_listed and unknown are not SAFE." });
export async function trustVerdictUrl(raw, opts = {}) {
  // Pre-check the requested host first (before DNS/fetch): a listed host is
  // never fetched, and still gets a BLOCK verdict if its DNS is dead.
  const parsed = new URL(raw);
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("only http/https URLs");
  if (parsed.username || parsed.password) throw new Error("URLs with embedded credentials are not auditable");
  const lists = await loadBlocklists(opts);
  const pre = await checkPhishingHosts([parsed.hostname], { lists, now: opts.now });
  if (pre.status === "listed") return blockedTrustResult(parsed, pre);
  const u = await assertPublicUrl(parsed.href);
  let agentReady;
  try {
    // Blocklist guard: every redirect hop is checked against the loaded
    // lists before it is fetched, so a listed hop is never fetched.
    agentReady = await agentReadyUrl(u.href, { validateUrl: makeBlocklistGuard(lists) });
  } catch (e) {
    if (e.code === "BLOCKLISTED_HOST") {
      const phishing = await checkPhishingHosts([parsed.hostname, e.host],
        { lists, now: opts.now });
      return blockedTrustResult(parsed, phishing,
        [`redirect target ${e.host} is blocklisted and was not fetched`]);
    }
    // Target unreachable: still report blocklist state honestly, then fail
    // as before (no fabricated score for a page we could not read).
    e.phishing = pre;
    throw e;
  }
  const hosts = [u.hostname, ...agentReady.redirectChain.flatMap((h) =>
    [new URL(h.from).hostname, new URL(h.to).hostname]),
    new URL(agentReady.url).hostname];
  const phishing = await checkPhishingHosts(hosts, { lists, now: opts.now });
  const lookalike = analyzeLookalikeHosts(hosts);
  // Never connect to / look up a listed final host (guard should have
  // caught it; this is defence in depth if lists changed mid-flight).
  const listedHost = normHost(new URL(agentReady.url).hostname);
  const [tlsInfo, domainAge, domainAuth] = phishing.status === "listed"
    ? [{ status: "not_checked_blocklisted", host: listedHost,
         meaning: "blocklisted host was not connected to — TLS not checked" },
       { status: "not_checked_blocklisted", host: listedHost,
         domain: registrableDomain(listedHost),
         meaning: "blocklisted host was not looked up — domain age not checked" },
       { status: "not_checked_blocklisted", domain: registrableDomain(listedHost),
         meaning: "blocklisted host was not looked up — domain-auth not checked" }]
    : await Promise.all([
        checkTlsCertificate(agentReady.url, opts),
        checkDomainAge(new URL(agentReady.url).hostname, opts),
        checkDomainAuth(new URL(agentReady.url).hostname, opts),
      ]);
  return combineTrustVerdict(agentReady, { phishing, lookalike, tls: tlsInfo, domainAge, domainAuth,
    redirectChain: agentReady.redirectChain, redirectHops: agentReady.redirectHops,
    requestedUrl: u.href, crossHostRedirect: agentReady.crossHostRedirect });
}

// --- Package safety pre-install verdict ($0.005, lane B 31 Dec 2026) ---
// Demand: package-scan median $0.01 / Q1 $0.005 across 77 x402 offers
// (Tanod Bazaar snapshot 2026-10-10, hand-checked); combined pre-install
// verdict was only 7/77 primary function. Token-safety payers are richer
// but incumbents run live honeypot sell simulation — a shallow bytecode
// clone would be inferior/misleading, so package-safety is the honest MVP.
// Sources (free, official, allowlisted hosts only — no user-supplied URL,
// so no SSRF surface): registry.npmjs.org + api.npmjs.org downloads,
// pypi.org JSON API, api.osv.dev /v1/query. Metadata + advisories only:
// package code is never downloaded, installed or executed.
const POPULAR_NPM = ["react","react-dom","express","lodash","axios","chalk","commander","debug","typescript","vite","webpack","eslint","prettier","jest","mocha","next","vue","angular","svelte","tailwindcss","zod","uuid","dotenv","cors","mongoose","prisma","socket.io","ws","yargs","inquirer","node-fetch","request","moment","dayjs","underscore","async","glob","rimraf","mkdirp","semver","minimist","qs","body-parser","jsonwebtoken","bcrypt","passport","pg","mysql2","redis","ioredis","openai","langchain","@types/node","@angular/core","@babel/core","@vue/compiler-sfc","three","babylonjs","electron","puppeteer","playwright","cheerio","sharp","jimp","ffmpeg-static"];
const POPULAR_PYPI = ["requests","numpy","pandas","django","flask","fastapi","pytest","setuptools","pip","wheel","urllib3","certifi","charset-normalizer","idna","six","python-dateutil","pytz","pyyaml","click","jinja2","markupsafe","werkzeug","sqlalchemy","pydantic","typing-extensions","annotated-types","httpx","aiohttp","boto3","botocore","s3transfer","cryptography","cffi","pycparser","pillow","matplotlib","scipy","scikit-learn","tensorflow","torch","transformers","openai","langchain","beautifulsoup4","lxml","selenium","playwright","uvicorn","starlette","gunicorn","celery","redis","psycopg2","pymongo","mysql-connector-python","openpyxl","xlrd","tqdm","colorama","packaging","attrs","pluggy","iniconfig","exceptiongroup","tomli","regex","filelock","huggingface-hub","tokenizers","safetensors","numpy-financial","python-dotenv","loguru","rich","typer","black","flake8","mypy","ruff"];
const editDistance = (a, b) => {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
    dp[i][j] = Math.min(dp[i-1][j] + 1, dp[i][j-1] + 1, dp[i-1][j-1] + (a[i-1] === b[j-1] ? 0 : 1));
  return dp[a.length][b.length];
};
export function typosquatOf(ecosystem, name) {
  const list = ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
  const n = name.toLowerCase();
  if (list.includes(n)) return null;
  const bare = n.replace(/^@[^/]+\//, "");
  let best = null;
  for (const p of list) {
    const pb = p.replace(/^@[^/]+\//, "");
    const sepVariant = bare.replace(/[-_.]/g, "") === pb.replace(/[-_.]/g, "") && bare !== pb;
    const d = sepVariant ? 1 : editDistance(bare, pb);
    if ((d === 1 || (d === 2 && bare.length >= 8)) && (!best || d < best.distance))
      best = { closest: p, distance: d, separatorVariant: sepVariant };
  }
  return best;
}
export function normalizePackageInput(input = {}) {
  let eco = String(input.ecosystem || "npm").toLowerCase().trim();
  if (["py", "python", "pypi"].includes(eco)) eco = "pypi";
  if (["js", "node", "nodejs", "npm"].includes(eco)) eco = "npm";
  if (!["npm", "pypi"].includes(eco)) throw new Error("ecosystem must be npm or pypi");
  let name = String(input.name || input.package || "").trim();
  let version = input.version ? String(input.version).trim() : null;
  if (eco === "pypi" && name.includes("==")) { const [a, b] = name.split("=="); name = a.trim(); version = version || b.trim(); }
  if (eco === "npm" && !version) {
    const at = name.lastIndexOf("@");
    if (at > 0) { version = name.slice(at + 1); name = name.slice(0, at); }
  }
  if (eco === "npm") {
    name = name.toLowerCase();
    if (!/^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name) || name.length > 214)
      throw new Error("invalid npm package name");
  } else {
    if (!/^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(name) || name.length > 100)
      throw new Error("invalid PyPI package name");
    name = name.toLowerCase().replace(/[-_.]+/g, "-");
  }
  if (version && !/^[A-Za-z0-9][A-Za-z0-9.+-]*$/.test(version)) throw new Error("invalid version");
  return { ecosystem: eco, name, version };
}
const SUSPICIOUS_SCRIPT = /(curl|wget)[^|]*\|\s*(sh|bash)|eval\s*\(|base64\s+(-d|--decode)|child_process|process\.env|https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i;
export function scorePackageSafety(f) {
  const reasons = [], flags = [];
  if (!f.exists) {
    return { score: 0, verdict: "DO_NOT_INSTALL",
      scoring: { method: "package not on registry forces score 0", deterministic: true, components: { exists: false }, score: 0 },
      reasons: [`${f.ecosystem} package "${f.name}" does not exist on the registry — hallucinated/slopsquat name risk; do not install`],
      flags: ["not_found", ...(f.typosquat ? ["typosquat"] : [])] };
  }
  if (f.versionNotFound) {
    return { score: 0, verdict: "DO_NOT_INSTALL",
      scoring: { method: "requested version not on registry forces score 0", deterministic: true, components: { versionNotFound: true }, score: 0 },
      reasons: [`version ${f.version} does not exist on ${f.ecosystem} (latest ${f.latestVersion || "unknown"}) — do not install this version`],
      flags: ["version_not_found", ...(f.typosquat ? ["typosquat"] : [])] };
  }
  let score = 100;
  const vulns = f.vulns || [];
  if (f.osvOk === false) { score -= 20; flags.push("osv_unavailable"); reasons.push("OSV vulnerability lookup unavailable — known-vulnerability status unknown, not clean"); }
  const malicious = vulns.some((v) => /^MAL-/i.test(v.id) || (v.aliases || []).some((a) => /^MAL-/i.test(a)));
  if (malicious) { score = 0; flags.push("malicious_advisory"); reasons.push("OSV malicious-package advisory (MAL-) for this version"); }
  else if (vulns.length) {
    const sev = (v) => /CRITICAL/i.test(v.severity || "") ? 25 : /HIGH/i.test(v.severity || "") ? 20 : /MODERATE|MEDIUM/i.test(v.severity || "") ? 12 : 8;
    const cut = Math.min(50, vulns.reduce((s, v) => s + sev(v), 0));
    score -= cut; flags.push("known_vulnerabilities");
    reasons.push(`${vulns.length} known OSV advisor${vulns.length === 1 ? "y" : "ies"} for ${f.version}` +
      (vulns[0]?.fixed?.length ? `; fixed in ${vulns[0].fixed.join(", ")}` : ""));
  } else if (f.osvOk !== false) reasons.push(`no known OSV advisories for ${f.version}`);
  if (f.deprecated) { score -= 40; flags.push("deprecated"); reasons.push(`deprecated: ${String(f.deprecated).slice(0, 120)}`); }
  if (f.yanked) { score -= 40; flags.push("yanked"); reasons.push("this version is yanked on PyPI"); }
  const scripts = f.installScripts || [];
  if (scripts.length) {
    const bad = scripts.some((s) => SUSPICIOUS_SCRIPT.test(s.command || ""));
    score -= bad ? 35 : 15; flags.push(bad ? "suspicious_install_script" : "install_script");
    reasons.push(`runs install script(s) ${scripts.map((s) => s.name).join(", ")}${bad ? " with suspicious pattern (pipe-to-shell/eval/env/network)" : ""}`);
  }
  if (f.sdistOnly) { score -= 10; flags.push("sdist_only"); reasons.push("PyPI sdist-only release: install builds from source (setup.py execution risk)"); }
  if (f.typosquat) {
    score -= f.typosquat.distance === 1 ? 35 : 20; flags.push("typosquat");
    reasons.push(`name is edit-distance ${f.typosquat.distance} from popular "${f.typosquat.closest}" — verify you meant this package`);
  }
  const days = (iso) => iso ? (Date.now() - Date.parse(iso)) / 864e5 : null;
  const vAge = days(f.publishedAt), pAge = days(f.createdAt);
  if (vAge !== null && vAge < 3) { score -= 15; flags.push("brand_new_release"); reasons.push(`version published ${Math.max(0, Math.floor(vAge))}d ago (<72h supply-chain cooldown)`); }
  else if (vAge !== null && vAge < 14) { score -= 7; reasons.push(`version published ${Math.floor(vAge)}d ago`); }
  if (pAge !== null && pAge < 30) { score -= 15; flags.push("new_package"); reasons.push(`package first published ${Math.max(0, Math.floor(pAge))}d ago`); }
  else if (pAge !== null && pAge < 180) score -= 5;
  if (f.weeklyDownloads != null) {
    if (f.weeklyDownloads < 100) { score -= 15; flags.push("low_downloads"); reasons.push(`only ${f.weeklyDownloads} npm downloads last week`); }
    else if (f.weeklyDownloads < 1000) { score -= 7; reasons.push(`${f.weeklyDownloads} npm downloads last week`); }
    else reasons.push(`${f.weeklyDownloads} npm downloads last week`);
  }
  if (f.maintainers != null && f.maintainers <= 1) { score -= 5; reasons.push(`${f.maintainers} maintainer(s) — bus-factor risk`); }
  if (!f.license) { score -= 10; flags.push("no_license"); reasons.push("no license declared"); }
  if (!f.repository) { score -= 10; flags.push("no_repository"); reasons.push("no source repository declared"); }
  if (f.latestVersion && f.version && f.version !== f.latestVersion) { score -= 5; reasons.push(`not latest (latest ${f.latestVersion})`); }
  if (f.ecosystem === "pypi") reasons.push("PyPI download counts and maintainer count not checked (no official count used)");
  score = Math.max(0, Math.min(100, Math.round(score)));
  const verdict = malicious || score < 50 ? "DO_NOT_INSTALL" : score >= 80 && f.osvOk !== false ? "INSTALL_OK" : "CAUTION";
  return { score, verdict, reasons, flags,
    scoring: weightedScoring("start 100, subtract fixed deductions per fired flag (malicious advisory = 0; OSV unavailable -20; vulns by severity capped -50; deprecated/yanked -40; suspicious install script -35, plain -15; typosquat -35/-20; sdist-only -10; brand-new release -15/-7; new package -15/-5; low downloads -15/-7; single maintainer -5; no license/repository -10 each; not latest -5), clamp 0-100; reasons[] names each deduction that fired",
      { startScore: 100, flags, osvOk: f.osvOk !== false }, score) };
}
async function fetchJsonCapped(url, opts = {}, cap = 8 * 1024 * 1024) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(10000),
    headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; package safety check)", ...(opts.headers || {}) } });
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > cap) throw new Error(`upstream response too large: ${new URL(url).host}`);
  let json = null;
  try { json = JSON.parse(buf.subarray(0, cap).toString("utf8")); } catch { /* non-json */ }
  return { status: res.status, json };
}
async function osvVulns(ecosystem, name, version) {
  try {
    const { status, json } = await fetchJsonCapped("https://api.osv.dev/v1/query", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ package: { name, ecosystem: ecosystem === "npm" ? "npm" : "PyPI" }, version }) });
    if (status !== 200 || !json) return { vulns: [], osvOk: false };
    return { osvOk: true, vulns: (json.vulns || []).slice(0, 20).map((v) => ({
      id: v.id, aliases: v.aliases || [], summary: String(v.summary || "").slice(0, 200),
      severity: v.database_specific?.severity || v.severity?.[0]?.score || null,
      fixed: [...new Set((v.affected || []).flatMap((a) => (a.ranges || []).flatMap((r) =>
        (r.events || []).filter((e) => e.fixed).map((e) => e.fixed))))].slice(0, 5),
    })) };
  } catch { return { vulns: [], osvOk: false }; }
}
export async function checkPackageSafety(input) {
  const { ecosystem, name, version: asked } = normalizePackageInput(input);
  const typosquat = typosquatOf(ecosystem, name);
  let facts;
  if (ecosystem === "npm") {
    const enc = encodeURIComponent(name);
    const [reg, dl] = await Promise.all([
      fetchJsonCapped(`https://registry.npmjs.org/${enc}`),
      fetchJsonCapped(`https://api.npmjs.org/downloads/point/last-week/${enc}`).catch(() => ({ status: 0, json: null })),
    ]);
    if (reg.status === 404) facts = { exists: false, ecosystem, name, typosquat };
    else if (reg.status !== 200 || !reg.json) throw new Error(`npm registry upstream HTTP ${reg.status}`);
    else {
      const latestVersion = reg.json["dist-tags"]?.latest || null;
      const version = asked || latestVersion;
      const vm = reg.json.versions?.[version];
      if (!vm) facts = { exists: true, ecosystem, name, version, latestVersion, typosquat, versionNotFound: true,
        deprecated: null, vulns: [], license: null, repository: reg.json.repository?.url || null };
      else facts = { exists: true, ecosystem, name, version, latestVersion, typosquat,
        deprecated: vm.deprecated || null, yanked: false,
        installScripts: ["preinstall", "install", "postinstall"].filter((k) => vm.scripts?.[k])
          .map((k) => ({ name: k, command: String(vm.scripts[k]).slice(0, 300) })),
        publishedAt: reg.json.time?.[version] || null, createdAt: reg.json.time?.created || null,
        weeklyDownloads: dl.json?.downloads ?? null,
        maintainers: Array.isArray(reg.json.maintainers) ? reg.json.maintainers.length : null,
        license: typeof vm.license === "string" ? vm.license : vm.license?.type || null,
        repository: typeof vm.repository === "string" ? vm.repository : vm.repository?.url || reg.json.repository?.url || null };
    }
  } else {
    const reg = await fetchJsonCapped(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
    if (reg.status === 404) facts = { exists: false, ecosystem, name, typosquat };
    else if (reg.status !== 200 || !reg.json) throw new Error(`PyPI upstream HTTP ${reg.status}`);
    else {
      const info = reg.json.info || {};
      const latestVersion = info.version || null;
      const version = asked || latestVersion;
      const files = reg.json.releases?.[version] || [];
      const allTimes = Object.values(reg.json.releases || {}).flat().map((f) => f.upload_time_iso_8601).filter(Boolean).sort();
      facts = { exists: true, ecosystem, name, version, latestVersion, typosquat,
        versionNotFound: files.length === 0,
        deprecated: null,
        yanked: files.length > 0 && files.every((f) => f.yanked),
        installScripts: [], sdistOnly: files.length > 0 && files.every((f) => f.packagetype === "sdist"),
        publishedAt: files.map((f) => f.upload_time_iso_8601).filter(Boolean).sort()[0] || null,
        createdAt: allTimes[0] || null, weeklyDownloads: null, maintainers: null,
        license: info.license_expression || info.license || null,
        repository: info.project_urls?.Source || info.project_urls?.Repository || info.project_urls?.Homepage || info.home_page || null };
    }
  }
  let osvOk = null;
  if (facts.exists && facts.version && !facts.versionNotFound) {
    const o = await osvVulns(ecosystem, name, facts.version);
    facts.vulns = o.vulns; osvOk = o.osvOk; facts.osvOk = o.osvOk;
  }
  const s = scorePackageSafety(facts);
  return { check: "package-safety", ecosystem, name, version: facts.version || asked || null,
    latestVersion: facts.latestVersion || null, exists: facts.exists, ...s,
    typosquat, vulns: facts.vulns || [],
    facts: { deprecated: facts.deprecated || null, yanked: Boolean(facts.yanked),
      installScripts: facts.installScripts || [], sdistOnly: Boolean(facts.sdistOnly),
      publishedAt: facts.publishedAt || null, createdAt: facts.createdAt || null,
      weeklyDownloads: facts.weeklyDownloads ?? null, maintainers: facts.maintainers ?? null,
      license: facts.license || null, repository: facts.repository || null, osvOk },
    sources: ecosystem === "npm"
      ? [`https://registry.npmjs.org/${name}`, `https://api.npmjs.org/downloads/point/last-week/${name}`, "https://api.osv.dev/v1/query"]
      : [`https://pypi.org/pypi/${name}/json`, "https://api.osv.dev/v1/query"],
    note: "Registry metadata + OSV advisories only; package code was not downloaded or executed. Evidence, not a safety guarantee." };
}
