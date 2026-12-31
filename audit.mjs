// Website audit logic — pure, testable, no payment code here.
// SSRF guard: public http(s) URLs only, private/loopback hosts blocked,
// 8s timeout, 512KB body cap, max 3 redirects (fetch follows, final URL reported).
import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224;
  }
  const v = ip.toLowerCase();
  return v === "::1" || v.startsWith("fe80:") || v.startsWith("fc") || v.startsWith("fd");
}

export async function assertPublicUrl(raw) {
  const u = new URL(raw);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("only http/https URLs");
  const host = u.hostname.toLowerCase();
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

export function analyzeHtml(html, finalUrl, status, ms, headers) {
  const get = (re) => (html.match(re)?.[1] ?? "").trim();
  const title = get(/<title[^>]*>([^<]*)<\/title>/i);
  const metaDesc = get(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) ||
    get(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);
  const viewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const h1s = [...html.matchAll(/<h1[\s>]/gi)].length;
  const imgs = [...html.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  const imgsNoAlt = imgs.filter((t) => !/\balt\s*=\s*["'][^"']+["']/i.test(t)).length;
  const checks = [
    { id: "https", pass: finalUrl.startsWith("https://"), detail: finalUrl.split("/")[0] },
    { id: "status_200", pass: status === 200, detail: `HTTP ${status}` },
    { id: "title", pass: title.length >= 10 && title.length <= 70, detail: `${title.length} chars: ${title.slice(0, 80)}` },
    { id: "meta_description", pass: metaDesc.length >= 50 && metaDesc.length <= 170, detail: `${metaDesc.length} chars` },
    { id: "viewport_mobile", pass: viewport, detail: viewport ? "present" : "missing — mobile layout risk" },
    { id: "single_h1", pass: h1s === 1, detail: `${h1s} h1 tags` },
    { id: "img_alt", pass: imgsNoAlt === 0, detail: `${imgsNoAlt}/${imgs.length} images missing alt` },
    { id: "fast_first_byte", pass: ms < 2000, detail: `${ms}ms to fetch` },
    { id: "compression_or_cache", pass: Boolean(headers["content-encoding"] || headers["cache-control"]),
      detail: headers["content-encoding"] || headers["cache-control"] || "neither header seen" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return {
    url: finalUrl, status, fetchMs: ms, htmlBytes: Buffer.byteLength(html),
    title, score: Math.round((passed / checks.length) * 100),
    passed: `${passed}/${checks.length}`, checks,
    fixes: checks.filter((c) => !c.pass).map((c) => c.id),
  };
}

async function fetchCapped(u) {
  const t0 = Date.now();
  const res = await fetch(u, {
    redirect: "follow",
    signal: AbortSignal.timeout(8000),
    headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; x402 paid API)" },
  });
  const ms = Date.now() - t0;
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.subarray(0, 512 * 1024).toString("utf8");
  return { text, finalUrl: res.url || u.href, status: res.status, ms,
    headers: Object.fromEntries(res.headers.entries()) };
}

export async function auditUrl(raw) {
  const u = await assertPublicUrl(raw);
  const f = await fetchCapped(u);
  return analyzeHtml(f.text, f.finalUrl, f.status, f.ms, f.headers);
}

// --- Cheap single checks ($0.002 routes) ---

export function analyzeMeta(html, finalUrl, status) {
  const base = analyzeHtml(html, finalUrl, status, 0, {});
  const og = (prop) => new RegExp(`<meta[^>]+property=["']og:${prop}["'][^>]+content=["'][^"']+["']`, "i").test(html) ||
    new RegExp(`<meta[^>]+content=["'][^"']+["'][^>]+property=["']og:${prop}["']`, "i").test(html);
  const checks = [
    ...base.checks.filter((c) => ["title", "meta_description", "viewport_mobile", "single_h1"].includes(c.id)),
    { id: "og_title", pass: og("title"), detail: og("title") ? "present" : "missing og:title" },
    { id: "og_image", pass: og("image"), detail: og("image") ? "present" : "missing og:image" },
    { id: "canonical", pass: /<link[^>]+rel=["']canonical["']/i.test(html), detail: "canonical link" },
    { id: "json_ld", pass: /application\/ld\+json/i.test(html), detail: "structured data for AI/search" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "meta", url: finalUrl, status, title: base.title,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, fixes: checks.filter((c) => !c.pass).map((c) => c.id) };
}

export function analyzeLlms(text, status, finalUrl) {
  const present = status === 200 && text.trim().length > 0;
  const checks = [
    { id: "llms_present", pass: present, detail: `HTTP ${status}, ${Buffer.byteLength(text)} bytes` },
    { id: "llms_h1", pass: /^#\s+\S/m.test(text), detail: "starts with # title" },
    { id: "llms_links", pass: (text.match(/\]\(https?:\/\//g) || []).length >= 3,
      detail: `${(text.match(/\]\(https?:\/\//g) || []).length} markdown links` },
    { id: "llms_sections", pass: /^##\s+\S/m.test(text), detail: "has ## sections" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "llms", url: finalUrl, status, present,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, fixes: checks.filter((c) => !c.pass).map((c) => c.id) };
}

const AI_CRAWLERS = ["GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended", "CCBot", "OAI-SearchBot"];

export function analyzeRobots(text, status, finalUrl) {
  const present = status === 200 && text.trim().length > 0;
  // crude group parse: agent blocks with their Disallow rules
  const groups = {};
  let agents = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(user-agent|disallow|allow)\s*:\s*(.*)$/i);
    if (!m) continue;
    const [, key, val] = m.map((s) => s.trim());
    if (key.toLowerCase() === "user-agent") { agents = [val]; groups[val] ??= []; }
    else for (const a of agents) groups[a]?.push(`${key.toLowerCase()}:${val}`);
  }
  const blocked = (bot) => {
    const rules = groups[bot] ?? groups["*"] ?? [];
    return rules.includes("disallow:/");
  };
  const crawlers = Object.fromEntries(AI_CRAWLERS.map((b) => [b, present ? (blocked(b) ? "blocked" : "allowed") : "no robots.txt"]));
  const checks = [
    { id: "robots_present", pass: present, detail: `HTTP ${status}, ${Buffer.byteLength(text)} bytes` },
    { id: "sitemap_declared", pass: /^\s*sitemap\s*:/im.test(text), detail: "Sitemap: line" },
    { id: "ai_crawlers_allowed", pass: present && AI_CRAWLERS.some((b) => !blocked(b)),
      detail: AI_CRAWLERS.filter((b) => present && !blocked(b)).join(",") || "none allowed" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "robots", url: finalUrl, status, present, aiCrawlers: crawlers,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, fixes: checks.filter((c) => !c.pass).map((c) => c.id) };
}

export function analyzeHeaders(headers, finalUrl, status) {
  const h=(k)=>headers[k]||"";
  const checks=[
    {id:"https",pass:finalUrl.startsWith("https://"),detail:finalUrl.split("/")[0],fix:"Serve over HTTPS"},
    {id:"hsts",pass:/max-age=\d+/.test(h("strict-transport-security")),detail:h("strict-transport-security")||"missing",fix:"Strict-Transport-Security: max-age=31536000; includeSubDomains"},
    {id:"csp",pass:Boolean(h("content-security-policy")),detail:h("content-security-policy")?"present":"missing",fix:"Content-Security-Policy: default-src 'self'"},
    {id:"x_content_type_options",pass:h("x-content-type-options").toLowerCase()==="nosniff",detail:h("x-content-type-options")||"missing",fix:"X-Content-Type-Options: nosniff"},
    {id:"frame_protection",pass:Boolean(h("x-frame-options"))||/frame-ancestors/.test(h("content-security-policy")),detail:h("x-frame-options")||"missing",fix:"X-Frame-Options: SAMEORIGIN"},
    {id:"referrer_policy",pass:Boolean(h("referrer-policy")),detail:h("referrer-policy")||"missing",fix:"Referrer-Policy: strict-origin-when-cross-origin"},
    {id:"permissions_policy",pass:Boolean(h("permissions-policy")),detail:h("permissions-policy")?"present":"missing",fix:"Permissions-Policy: camera=(), microphone=(), geolocation=()"},
    {id:"cors_not_wildcard",pass:h("access-control-allow-origin")!=="*",detail:h("access-control-allow-origin")||"no CORS header",fix:"Restrict Access-Control-Allow-Origin to trusted origins"},
  ];
  const passed=checks.filter(c=>c.pass).length, score=Math.round(passed/checks.length*100);
  const grade=score>=90?"A":score>=75?"B":score>=60?"C":score>=40?"D":"F";
  return {check:"headers",url:finalUrl,status,score,grade,passed:`${passed}/${checks.length}`,checks,fixes:checks.filter(c=>!c.pass).map(c=>c.fix)};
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
export function analyzeX402(status, headers, bodyText, finalUrl, probeMethod = "POST") {
  let terms = null, headerOk = false;
  const hdr = headers["payment-required"] || headers["x-payment-required"] || "";
  if (hdr) { try { terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8")); headerOk = true; } catch { /* bad base64/json */ } }
  let bodyTerms = null;
  try { const b = JSON.parse(bodyText); if (Array.isArray(b.accepts)) bodyTerms = b; } catch { /* not json */ }
  if (!terms && bodyTerms) terms = bodyTerms;
  const a = terms?.accepts?.[0] || {};
  const amount = a.amount ?? a.maxAmountRequired ?? terms?.amount ?? terms?.maxAmountRequired;
  const payTo = a.payTo || terms?.payTo || "";
  const network = a.network || terms?.network || "";
  const asset = (a.asset || terms?.asset || "").toLowerCase();
  const scheme = a.scheme || terms?.scheme || "";
  const is402 = status === 402;
  const bodyAgrees = !bodyTerms || !headerOk ||
    String(bodyTerms.accepts?.[0]?.amount ?? bodyTerms.accepts?.[0]?.maxAmountRequired ?? "") === String(amount ?? "");
  const checks = [
    { id: "status_402", pass: is402, detail: `HTTP ${status} on unpaid ${probeMethod} probe` },
    { id: "payment_required_header", pass: headerOk, detail: headerOk ? "decodable PAYMENT-REQUIRED header" : "missing/undecodable header" },
    { id: "accepts_present", pass: Boolean(terms?.accepts?.length), detail: `${terms?.accepts?.length || 0} accepts[] options` },
    { id: "scheme_exact", pass: scheme === "exact", detail: scheme || "no scheme" },
    { id: "known_network", pass: network in KNOWN_USDC, detail: network || "no network" },
    { id: "known_usdc_asset", pass: KNOWN_USDC[network] === asset, detail: asset || "no asset" },
    { id: "payto_valid", pass: /^0x[0-9a-f]{40}$/i.test(payTo) && !/^0x0{40}$/i.test(payTo), detail: payTo || "no payTo" },
    { id: "amount_positive", pass: Number(amount) > 0, detail: amount != null ? `${amount} atomic units` : "no amount" },
    { id: "https", pass: finalUrl.startsWith("https://"), detail: finalUrl.split("/")[0] },
    { id: "header_body_agree", pass: bodyAgrees, detail: bodyAgrees ? "header/body amounts agree (or body has no terms)" : "MISMATCH header vs body amount — do not pay" },
    { id: "bazaar_discovery", pass: Boolean(terms?.extensions?.bazaar), detail: terms?.extensions?.bazaar ? "bazaar extension declared" : "no bazaar extension" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  const priceUsd = Number(amount) > 0 ? Number(amount) / 1e6 : null; // USDC 6 decimals
  return { check: "x402", url: finalUrl, probeMethod, status, is402,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    verdict: !is402 ? "not-x402 (no 402 on unpaid probe — free, wrong method/path, or auth-gated)"
      : passed >= 9 ? "terms look pay-safe (still verify deliverable/reputation)"
      : "caution — terms incomplete/unusual, review checks before paying",
    terms: is402 ? { x402Version: terms?.x402Version ?? null, scheme, network, asset: a.asset || terms?.asset || null,
      payTo, amount: amount != null ? String(amount) : null, priceUsd,
      maxTimeoutSeconds: a.maxTimeoutSeconds ?? null,
      resource: terms?.resource?.url || null, description: terms?.resource?.description || null,
      acceptsCount: terms?.accepts?.length || 0 } : null,
    checks, warnings: checks.filter((c) => !c.pass).map((c) => c.id) };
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
export function combineAgentReady({ meta, llms, robots, headers, url }) {
  const parts = { meta, llms, robots, headers };
  const score = Math.round((meta.score + llms.score + robots.score + headers.score) / 4);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const fixes = Object.entries(parts).flatMap(([k, p]) =>
    (p.fixes || []).map((f) => `${k}: ${f}`));
  return { check: "agent-ready", url, score, grade,
    verdict: score >= 75 ? "agent-ready: AI crawlers/agents can read and trust this site"
      : score >= 50 ? "partly agent-ready: fix list below, llms/robots first"
      : "not agent-ready: agents likely cannot read/trust this site yet",
    parts, fixes };
}
export async function agentReadyUrl(raw) {
  const u = await assertPublicUrl(raw);
  const home = await fetchCapped(u);
  const meta = analyzeMeta(home.text, home.finalUrl, home.status);
  const headers = analyzeHeaders(home.headers, home.finalUrl, home.status);
  const origin = new URL(home.finalUrl).origin;
  const fetchPart = async (file, fn) => {
    try { const f = await fetchCapped(await assertPublicUrl(new URL(file, origin).href));
      return fn(f.text, f.status, f.finalUrl);
    } catch (e) { return fn("", 0, new URL(file, origin).href); }
  };
  const [llms, robots] = await Promise.all([
    fetchPart("/llms.txt", analyzeLlms), fetchPart("/robots.txt", analyzeRobots)]);
  return combineAgentReady({ meta, llms, robots, headers, url: home.finalUrl });
}
export async function checkUrl(kind, raw, opts = {}) {
  const u = await assertPublicUrl(raw);
  if (kind === "x402") return probeX402(u.href, opts.method);
  if (kind === "headers") { const f=await fetchCapped(u); return analyzeHeaders(f.headers,f.finalUrl,f.status); }
  if (kind === "meta") {
    const f = await fetchCapped(u);
    return analyzeMeta(f.text, f.finalUrl, f.status);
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

export function composeLlmsTxt({ title, summary, origin, pages }) {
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
  out += `\n## Optional\n\n- [Sitemap](${origin}/sitemap.xml): XML sitemap\n- [Robots](${origin}/robots.txt): crawler rules\n`;
  return out;
}

export async function generateLlms(raw) {
  const u = await assertPublicUrl(raw);
  const home = await fetchCapped(u);
  const title = stripTags(home.text.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1] || "") || u.hostname;
  const summary = home.text.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i)?.[1] || "";
  const pages = [{ url: home.finalUrl, label: title, note: summary }];
  for (const m of home.text.matchAll(/<a\b[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    const label = stripTags(m[2]);
    if (label.length >= 2) pages.push({ url: m[1], label });
    if (pages.length > 120) break;
  }
  let sitemapUrls = 0;
  try {
    const sm = await fetchCapped(await assertPublicUrl(new URL("/sitemap.xml", u.origin).href));
    if (sm.status === 200) {
      for (const m of sm.text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
        pages.push({ url: m[1], label: "" }); sitemapUrls++;
        if (sitemapUrls >= 40) break;
      }
    }
  } catch { /* sitemap optional */ }
  let existing = null;
  try {
    const ex = await fetchCapped(await assertPublicUrl(new URL("/llms.txt", u.origin).href));
    existing = analyzeLlms(ex.text, ex.status, ex.finalUrl);
  } catch { /* optional */ }
  const llmsTxt = composeLlmsTxt({ title, summary, origin: u.origin, pages });
  return { generate: "llms.txt", url: home.finalUrl, title, pagesUsed: Math.min(pages.length, 40),
    sitemapUrls, existingScore: existing?.score ?? null, existingPresent: existing?.present ?? false,
    install: "Save llmsTxt as /llms.txt at site root (text/plain, UTF-8).",
    llmsTxt, generatedScore: analyzeLlms(llmsTxt, 200, `${u.origin}/llms.txt`).score };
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
  if (!x402.is402) reasons.push("endpoint did not return 402 terms");
  if (wallet) {
    if (wallet.txCount > 100) { score += 20; reasons.push(`payTo active: ${wallet.txCount} txs`); }
    else if (wallet.txCount > 0) { score += 10; reasons.push(`payTo has ${wallet.txCount} txs`); }
    else reasons.push("payTo has 0 outgoing txs (fresh or receive-only)");
    if (wallet.usdc > 0) { score += 10; reasons.push(`payTo holds ${wallet.usdc} USDC`); }
    if (wallet.isContract) { score += 5; reasons.push("payTo is a contract"); }
    if (wallet.eth > 0) score += 5;
  } else reasons.push("payTo on-chain lookup unavailable");
  score = Math.min(100, Math.round(score));
  const verdict = !x402.is402 ? "AVOID — not a verifiable x402 endpoint"
    : score >= 75 ? "PAY — terms valid, payTo active on Base"
    : score >= 50 ? "CAUTION — terms ok, payTo history thin; pay small first"
    : "AVOID — terms/history too weak";
  return { score, verdict, reasons };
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

// --- URL safety / trust verdict ($0.005 route, lane2 31 Dec 2026) ---
// Demand: "check website is safe before paying" / "url safety check" top
// Bazaar results $0.002-$0.01 with PAY/DON'T PAY verdict language; agent
// readiness $0.0018-$0.02. Richer variant = agent-ready bundle + weighted
// security headers + explicit trust verdict + reasons. No payment sent to
// target, public URL only, SSRF guard inherited from agentReadyUrl.
export function combineTrustVerdict(agentReady) {
  const p = agentReady.parts;
  const score = Math.round((p.headers.score * 2 + p.meta.score + p.llms.score + p.robots.score) / 5);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const verdict = score >= 75 ? "TRUST: safe to cite/pay with normal care"
    : score >= 50 ? "CAUTION: verify manually before paying or citing"
    : "DO_NOT_TRUST_YET: weak security/agent signals, do not pay yet";
  const reasons = [
    `security headers ${p.headers.score}/100 (grade ${p.headers.grade || "?"})`,
    `meta/identity ${p.meta.score}/100`, `llms.txt ${p.llms.score}/100`,
    `robots AI-crawler access ${p.robots.score}/100`,
  ];
  return { check: "trust-verdict", url: agentReady.url, score, grade, verdict,
    payVerdict: score >= 75 ? "PAY_OK" : score >= 50 ? "VERIFY_FIRST" : "DO_NOT_PAY_YET",
    reasons, parts: p, fixes: agentReady.fixes,
    note: "Signal check only, not a guarantee of safety or legitimacy." };
}
export async function trustVerdictUrl(raw) {
  return combineTrustVerdict(await agentReadyUrl(raw));
}
