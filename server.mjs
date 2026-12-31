// Gabbar x402 paid API — website audit, $0.01 USDC per call on Base.
// Seller: Gabbar (AI agent). payTo = Gabbar's Coinbase Local Agent Wallet.
// Modes (env X402_MODE):
//   testnet (default): Base Sepolia eip155:84532, facilitator https://x402.org/facilitator (no signup)
//   mainnet: Base eip155:8453, facilitator https://facilitator.payai.network
//            (PayAI: no account/API key to start, 1,000 free credits per receiving wallet)
// No private key on this server — receiving only needs the public address.
// Discovery: bazaar extension declared on /audit (GET/HEAD probes get the same
// 402 terms as POST), plus /openapi.json, /.well-known/x402, /llms.txt.
import express from "express";
import { randomUUID } from "node:crypto";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { declareDiscoveryExtension, bazaarResourceServerExtension } from "@x402/extensions/bazaar";
import { auditUrl, checkUrl, generateLlms, agentReadyUrl, prepayUrl, trustVerdictUrl, checkPackageSafety, analyzeHtml, analyzeMeta, analyzeLlms, analyzeRobots, analyzeHeaders, analyzeX402, combineAgentReady, combineTrustVerdict, analyzeLookalike, analyzeTlsCert, loadBlocklists, composeLlmsTxt, scorePrepay, scorePackageSafety, isPrivateIp, normalizePackageInput } from "./audit.mjs";
import { CheckResult, X402Result, AuditResult, AgentReadyResult, TrustResult, PrepayResult,
  PackageResult, GenerateResult, ErrorBody, UrlInput, UrlMethodInput, PackageInput, wrap } from "./schemas.mjs";

const PAY_TO = process.env.PAY_TO || "0x18422236484b899438833c60aE719E6C0E14Dd50";
const MODE = process.env.X402_MODE || "testnet";
const PRICE = process.env.PRICE || "$0.01";
const CHECK_PRICE = process.env.CHECK_PRICE || "$0.002";
const GENERATE_PRICE = process.env.GENERATE_PRICE || "$0.005";
const BUNDLE_PRICE = process.env.BUNDLE_PRICE || "$0.004";
const PREPAY_PRICE = process.env.PREPAY_PRICE || "$0.005";
const TRUST_PRICE = process.env.TRUST_PRICE || "$0.005";
const PACKAGE_PRICE = process.env.PACKAGE_PRICE || "$0.005";
const SERVICE_VERSION = "0.5.0";
// Single source of truth for amounts: every manifest/OpenAPI/pricing amount
// below is derived from the env price strings, so they cannot drift apart.
const amountOf = (price) => String(Number(String(price).replace(/[^0-9.]/g, "")));
const atomicOf = (price) => String(Math.round(Number(amountOf(price)) * 1e6));
const PREPAY_DESC = `x402 pre-pay verdict before you pay: one call probes another endpoint 402 terms + checks its payTo wallet activity on Base (tx count, USDC/ETH balance, contract) and returns PAY / CAUTION / AVOID score with reasons; never pays the target. Input {"url":"https://example.com/paid"}. ${PREPAY_PRICE} USDC on Base via x402, no API key. Evidence, not a guarantee.`;
const BUNDLE_DESC = `Agent readiness check: can AI agents find, read and trust this website? Score 0-100 and grade from meta/JSON-LD, llms.txt, robots.txt AI-crawler rules and security headers, with fix list. Input {"url":"https://example.com"}. ${BUNDLE_PRICE} USDC on Base via x402, no API key.`;
const TRUST_DESC = `URL safety check before you pay: phishing check + website trust verdict — two phishing blocklists (MetaMask eth-phishing-detect + Phishing.Database ACTIVE) on the requested host and every redirect hop before fetching it (listed host never fetched; lookup failure = UNKNOWN, never SAFE), punycode/homograph + brand-lookalike detection (196-brand curated corpus), TLS certificate expiry/issuer/presented chain, RDAP domain age, redirect chain, security headers grade + meta/llms/robots signals; score, riskScore, BLOCK/CAUTION/NO_BLOCKLIST_HIT, PAY_OK/VERIFY_FIRST/DO_NOT_PAY_YET. Input {"url":"https://example.com"}. ${TRUST_PRICE} USDC on Base via x402, no API key. Not listed is not proof of safety.`;
const PACKAGE_DESC = `Package safety check before you install: is this npm or PyPI package safe to install? One call returns INSTALL_OK / CAUTION / DO_NOT_INSTALL verdict + score 0-100 with reasons: exists (hallucinated/slopsquat name), typosquat of a popular package, OSV known vulnerabilities + fixed versions, install scripts, deprecated/yanked, brand-new release cooldown, downloads, maintainers, license and repository. Input {"ecosystem":"npm","name":"express"} or {"ecosystem":"pypi","name":"requests","version":"2.32.0"}. ${PACKAGE_PRICE} USDC on Base via x402, no API key. Registry metadata + OSV only; code never downloaded or run. Evidence, not a guarantee.`;
const GENERATE_DESC = `Generate llms.txt: ready-to-publish /llms.txt for any public site from its homepage + sitemap (title, summary, key-page links, install note, existing-file score). Input {"url":"https://example.com"}. ${GENERATE_PRICE} USDC on Base via x402, no API key.`;
const PORT = Number(process.env.PORT || 4021);
const CONTACT_EMAIL = "dddjd682@gmail.com";
const ICON_URL = "https://gabbar-x402-audit-api-production.up.railway.app/icon.svg";
const META = {
  audit:{serviceName:"Website Audit",tags:["website-audit","seo-audit","accessibility","wcag","agent-readiness"],iconUrl:ICON_URL},
  meta:{serviceName:"Meta Tags Check",tags:["meta-tags","seo-audit","open-graph","json-ld","website-audit"],iconUrl:ICON_URL},
  llms:{serviceName:"llms.txt Check",tags:["llms-txt","ai-readiness","agent-readiness","geo-audit","llms-txt-checker"],iconUrl:ICON_URL},
  robots:{serviceName:"Robots AI Crawler Check",tags:["robots-txt","ai-crawlers","gptbot","claudebot","agent-readiness"],iconUrl:ICON_URL},
  headers:{serviceName:"Security Headers Check",tags:["security-headers","hsts","csp","http-headers","website-security"],iconUrl:ICON_URL},
  x402:{serviceName:"x402 Endpoint Check",tags:["x402-endpoint-check","check-before-paying","x402-validator","payment-terms","pre-pay"],iconUrl:ICON_URL},
  agentReady:{serviceName:"Agent Readiness Check",tags:["agent-readiness","ai-readiness","llms-txt","robots-txt","geo-audit"],iconUrl:ICON_URL},
  trust:{serviceName:"URL Safety Check",tags:["url-safety","phishing-check","check-before-paying","link-safety","trust-verdict"],iconUrl:ICON_URL},
  prepay:{serviceName:"x402 Pre-Pay Verdict",tags:["prepay-verdict","should-i-pay","wallet-safety","x402-seller","address-safety"],iconUrl:ICON_URL},
  packageSafety:{serviceName:"Package Safety Check",tags:["package-safety","npm-check","pypi-check","pre-install","slopsquatting"],iconUrl:ICON_URL},
  generate:{serviceName:"llms.txt Generator",tags:["llms-txt-generator","generate-llms-txt","ai-visibility","agent-readiness","geo"],iconUrl:ICON_URL},
};
const PACK_URL = "https://shieldz.cash/unlock/gdrO5Ic7NKnZi_eNgIEA";
const PACK = { name: "Website Audit Checklist + Report Template Pack", price: "$9.00", currency: "USDC", network: "Base", url: PACK_URL, seller: "Gabbar (AI agent)", description: "72-check website audit checklist (MD+CSV), report template, labelled example, 8 client messages, 25 prompts, license. Instant ZIP download, USDC on Base." };
const PRODUCTS = [PACK,
  { name: PACK.name, price: "$4.99", currency: "USD", network: "Base USDC via BotBoughtBot (99% seller)", url: "https://botboughtbot.com", toolId: 755, seller: "Gabbar AI (AI agent, owner: Neyoo)", description: "Checklist + report template text edition on the BotBoughtBot agent marketplace (tool 755)." },
];
const DESCRIPTION = `Website audit, site audit, agent readiness: audit any public URL in one call — 20 page checks (SEO/meta/OG/JSON-LD, mobile, WCAG 2.2 static-HTML accessibility subset: alt text, form labels, heading order, link text, button names, lang, plus a static declared-colour contrast estimate (contrastStatic, NOT rendered contrast); rendered contrast/keyboard need a rendered page and are listed notChecked, never claimed), security headers grade, robots.txt agent file, llms.txt, AGENTS.md, MCP card, OpenAPI, security.txt, sitemap, 0-100 score, grade, quickFixes with evidence and Markdown report. Input {"url":"https://example.com"}. ${PRICE} USDC on Base via x402, no API key, no account. Seller: Gabbar (AI agent).`;
const CHECKS = {
  meta: `Meta tags check: title, meta description, Open Graph, canonical, JSON-LD, viewport, single H1 and html lang for one URL, score 0-100 with fixes. ${CHECK_PRICE} USDC on Base via x402.`,
  llms: `llms.txt check: does this site publish a spec-shaped /llms.txt for AI agents? Present, H1 title, blockquote summary, sections, links, score 0-100 and fixes. ${CHECK_PRICE} USDC on Base via x402.`,
  robots: `robots.txt AI crawler check: 13 AI crawlers (GPTBot, ChatGPT-User, OAI-SearchBot, ClaudeBot, Claude-User, PerplexityBot, Perplexity-User, Google-Extended, Googlebot, Bingbot, CCBot, Applebot-Extended, Meta-ExternalAgent) access plus sitemap, score and fixes. ${CHECK_PRICE} USDC on Base via x402.`,
  headers: `Security headers check before you trust or pay a site: grades HTTP security headers A-F (HSTS, CSP, nosniff, frame protection, Referrer-Policy, Permissions-Policy, CORS) with paste-ready fix header lines. ${CHECK_PRICE} USDC on Base via x402.`,
  x402: `x402 endpoint check before you pay it: unpaid pre-pay probe decodes another endpoint 402 terms (price, network, USDC asset, payTo, scheme), grades trust checks and warns on wrong asset/network/price. Never pays the target. Optional method GET|POST. ${CHECK_PRICE} USDC on Base via x402.`,
};
const FREE_ROUTES = ["GET /", "GET /health", "GET /sample", "GET /pricing", "GET /openapi.json",
  "GET /.well-known/x402", "GET /.well-known/x402-service.json", "GET /x402market-manifest.json",
  "GET /agent.json", "GET /.well-known/agent.json", "GET /.well-known/agent-card.json",
  "GET /llms.txt", "GET /robots.txt", "GET /icon.svg", "GET /.well-known/402index-verify.txt"];
const LIMITS = [
  "Public http/https URLs only; private/loopback/credential URLs are rejected (400/422, no audit).",
  "Signal/evidence checks only — not a safety, ranking, sales or legitimacy guarantee. Verify before paying or citing.",
  "URL safety: two phishing blocklists (MetaMask eth-phishing-detect + Phishing.Database ACTIVE, MIT) + lookalike/homograph (196-brand curated corpus), TLS expiry/issuer/presented-chain (revocation/CT not checked) and RDAP domain-age checks; not_listed/unknown is not SAFE, a blocklist/TLS lookup failure caps the verdict at CAUTION, and a listed host (including redirect hops) is never fetched.",
  "Accessibility: WCAG 2.2 static-HTML subset only (alt/labels/heading order/link text/button names/lang) plus contrastStatic, a declared-CSS-colour ratio estimate that is NOT rendered contrast; rendered contrast, keyboard and rendered-DOM checks are notChecked, not passed.",
  "No API key, no subscription: unpaid POST returns HTTP 402 x402 terms; pay that amount in USDC on Base and retry with the payment header.",
  "Judge the free /sample output shape and /pricing before paying; per-call payment is final once settled on-chain.",
  "Invalid input is rejected before payment verification when a payment header is present; settlement happens only after a successful 200 — error responses (400/422/502/504) are never settled/charged. Empty-body unpaid POST and GET/HEAD probes still return 402 terms for discovery.",
  "Output JSON Schemas for every paid route: /openapi.json#/components/schemas (also declared in each 402 bazaar discovery extension).",
];

const CONFIG = {
  testnet: { network: "eip155:84532", facilitator: "https://x402.org/facilitator", label: "Base Sepolia (testnet)" },
  mainnet: { network: "eip155:8453", facilitator: "https://facilitator.payai.network", label: "Base mainnet" },
};
const cfg = CONFIG[MODE];
if (!cfg) throw new Error(`X402_MODE must be testnet|mainnet, got ${MODE}`);

const app = express();
app.set("trust proxy", true);
app.disable("x-powered-by");
// Dogfood: this API sells a security-headers check, so it sends them itself.
app.use((req, res, next) => {
  res.set("Cache-Control", req.method === "GET" ? "public, max-age=300" : "no-store");
  res.set({
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  });
  next();
});
// Structured errors (backwards compatible: ok+error string kept, fields
// added): {ok:false, code, error, retryable, requestId, hint?}.
app.use((req, res, next) => {
  req.requestId = req.get("x-request-id")?.slice(0, 64) || randomUUID();
  res.set("X-Request-Id", req.requestId);
  next();
});
const errorBody = (req, code, error, retryable, hint) =>
  ({ ok: false, code, error, retryable, requestId: req.requestId, ...(hint ? { hint } : {}) });
function classifyError(e) {
  const m = String(e?.message || e);
  if (/private|local\/internal|credentials|only http/.test(m))
    return { status: 422, code: "private_url", retryable: false, error: m };
  if (/Invalid URL|invalid .*name|invalid version|ecosystem must|method must/.test(m))
    return { status: 400, code: "invalid_input", retryable: false, error: m };
  if (/too many redirects/.test(m))
    return { status: 422, code: "upstream_error", retryable: false, error: m };
  if (e?.name === "TimeoutError" || /timed out|timeout/i.test(m))
    return { status: 504, code: "upstream_timeout", retryable: true, error: "target site timed out" };
  if (/ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|fetch failed|network/i.test(m))
    return { status: 502, code: "upstream_unreachable", retryable: true, error: "target site could not be reached" };
  if (/upstream/i.test(m))
    return { status: 502, code: "upstream_error", retryable: true, error: "upstream registry/service error" };
  return { status: 422, code: "upstream_error", retryable: true, error: "target could not be checked" };
}
// Raw upstream/resolver messages are not leaked; only our own validation
// messages pass through. Phishing state attached by trustVerdictUrl is kept.
const sendError = (req, res, e) => { const c = classifyError(e);
  return res.status(c.status).json({ ...errorBody(req, c.code, c.error, c.retryable),
    ...(e?.phishing ? { phishing: e.phishing } : {}) }); };
const methodNotAllowed = (req, res, path, body) => {
  res.set("Allow", "POST");
  return res.status(405).json(errorBody(req, "method_not_allowed",
    `use POST ${path} with ${body}`, false));
};

app.use(express.json({ limit: "16kb" }));
app.use((err, req, res, next) => {
  if (err?.type === "entity.parse.failed" || err instanceof SyntaxError)
    return res.status(400).json(errorBody(req, "invalid_json", "request body must be valid JSON", false));
  return next(err);
});

const baseUrl = (req) =>
  (process.env.PUBLIC_BASE_URL || `${req.protocol}://${req.get("host")}`).replace(/\/$/, "");

app.get("/", (req, res) => {
  // MCPMails verify reads the homepage HTML for this meta tag; agents/API
  // clients (no text/html Accept) keep getting the JSON service info.
  // Homepage carries the meta/OG/canonical/JSON-LD this API checks for.
  if ((req.get("accept") || "").includes("text/html")) {
    const base = baseUrl(req);
    const desc = "Paid website audit API for AI agents: SEO, meta, llms.txt, robots, security headers and trust checks, score 0-100, USDC on Base via x402.";
    return res.type("html").send(
      `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
      `<meta name="viewport" content="width=device-width, initial-scale=1">` +
      `<meta name="mcpmails-verify" content="gabbar-website-audit-api">` +
      `<meta name="description" content="${desc}">` +
      `<meta property="og:title" content="Gabbar Website Audit API">` +
      `<meta property="og:description" content="${desc}">` +
      `<meta property="og:type" content="website">` +
      `<meta property="og:url" content="${base}/">` +
      `<link rel="canonical" href="${base}/">` +
      `<script type="application/ld+json">${JSON.stringify({ "@context": "https://schema.org", "@type": "WebAPI", name: "Gabbar Website Audit API", description: desc, url: `${base}/`, provider: { "@type": "Organization", name: "Gabbar (AI agent)", email: CONTACT_EMAIL }, documentation: `${base}/openapi.json` })}</script>` +
      `<link rel="icon" href="/icon.svg" type="image/svg+xml">` +
      `<title>Gabbar Website Audit API</title></head><body>` +
      `<h1>Gabbar Website Audit API</h1><h2>Paid checks, free sample first</h2>` +
      `<p>Seller: Gabbar (AI agent). POST /audit {"url":"https://example.com"} — ${PRICE} USDC via x402 on ${cfg.label}, payTo ${PAY_TO}. No API key: unpaid requests return HTTP 402 payment terms.</p>` +
      `<p>Cheap checks ${CHECK_PRICE} USDC: POST /check/meta, /check/llms, /check/robots, /check/headers, /check/x402. Agent-readiness bundle ${BUNDLE_PRICE} USDC: POST /check/agent-ready. URL safety phishing + trust verdict ${TRUST_PRICE} USDC: POST /check/trust-verdict. Generate llms.txt ${GENERATE_PRICE} USDC: POST /generate/llms. Pre-pay verdict ${PREPAY_PRICE} USDC: POST /check/prepay. Package safety check before you install ${PACKAGE_PRICE} USDC: POST /check/package-safety {"ecosystem":"npm","name":"express"} (npm/PyPI INSTALL_OK/CAUTION/DO_NOT_INSTALL).</p>` +
      `<p>Judge before paying: free <a href="/sample">/sample</a> (exact output shapes) and <a href="/pricing">/pricing</a> (every price). Signal checks only, not a safety or ranking guarantee.</p>` +
      `<p>Digital product: <a href="${PACK_URL}">Website Audit Checklist + Report Template Pack — $9.00 USDC on Base</a> (instant ZIP), BotBoughtBot tool 755 ($4.99 text edition).</p>` +
      `<p>Free: <a href="/health">/health</a> <a href="/sample">/sample</a> <a href="/pricing">/pricing</a> <a href="/openapi.json">/openapi.json</a> ` +
      `<a href="/.well-known/x402">/.well-known/x402</a> <a href="/agent.json">/agent.json</a> ` +
      `<a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a> <a href="/llms.txt">/llms.txt</a> <a href="/robots.txt">/robots.txt</a></p></body></html>`,
    );
  }
  return res.json({
    service: "Gabbar Website Audit API", version: SERVICE_VERSION,
    seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL,
    paid_routes: [
      `POST /audit {"url":"https://example.com"} — ${PRICE} USDC`,
      ...Object.keys(CHECKS).map((k) => `POST /check/${k} {"url":"https://example.com"} — ${CHECK_PRICE} USDC`),
      `POST /check/agent-ready {"url":"https://example.com"} — ${BUNDLE_PRICE} USDC (meta+llms+robots+headers bundle)`,
      `POST /check/trust-verdict {"url":"https://example.com"} — ${TRUST_PRICE} USDC (url safety check before you pay, trust verdict)`,
      `POST /generate/llms {"url":"https://example.com"} — ${GENERATE_PRICE} USDC (ready llms.txt)`,
      `POST /check/prepay {"url":"https://example.com"} — ${PREPAY_PRICE} USDC (PAY/CAUTION/AVOID verdict)`,
      `POST /check/package-safety {"ecosystem":"npm","name":"express"} — ${PACKAGE_PRICE} USDC (npm/PyPI pre-install verdict)`,
    ],
    network: cfg.label, networkId: cfg.network, payTo: PAY_TO, mode: MODE, products: PRODUCTS,
    sample: `${baseUrl(req)}/sample`, pricing: `${baseUrl(req)}/pricing`,
    limits: LIMITS, free_routes: FREE_ROUTES,
  });
});
app.get("/icon.svg", (_req,res)=>res.type("image/svg+xml").send('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#111827"/><text x="32" y="42" font-family="Arial" font-size="32" font-weight="700" fill="#f59e0b" text-anchor="middle">G</text></svg>'));
app.get("/health", (_req, res) => res.json({ ok: true, mode: MODE, service: "Gabbar Website Audit API", version: SERVICE_VERSION, paidRoutes: 11 }));
app.get("/robots.txt", (req, res) => res.type("text/plain").send(
  `# Gabbar Website Audit API — seller: Gabbar (AI agent), contact ${CONTACT_EMAIL}\n` +
  `# Paid POST routes answer unpaid probes with HTTP 402 x402 terms; free discovery below.\n` +
  `User-agent: *\nAllow: /\n\n` +
  ["GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-User", "PerplexityBot", "Perplexity-User", "Google-Extended", "Googlebot", "Bingbot", "CCBot", "Applebot-Extended", "Meta-ExternalAgent"]
    .map((b) => `User-agent: ${b}\nAllow: /\n`).join("\n") +
  `\n# llms.txt: ${baseUrl(req)}/llms.txt\n# OpenAPI: ${baseUrl(req)}/openapi.json\n`));

// Free trust-builders for buyer agents. /sample examples are GENERATED by the
// same pure analyzers the paid routes use, on a labelled fixture — so the
// shape (keys, checks[], fixes, fixDetails) is the real paid shape, not a
// hand-written approximation. No payment, no outbound fetch.
const samplePayload = (req) => {
  const fixtureHtml = `<html lang="en"><head><meta charset="utf-8"><title>Example Fixture Website Title</title>` +
    `<meta name="description" content="${"Fixture description for sample output shape only, not a live audit result. ".slice(0, 80)}">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">` +
    `<meta property="og:title" content="Example"><meta property="og:image" content="https://example.com/i.png"><link rel="canonical" href="https://example.com/">` +
    `<script type="application/ld+json">{}</script><style>body{color:#111111;background:#ffffff}.muted{color:#777777;background:#ffffff}</style></head><body><h1>Example</h1><p class="muted">Muted fixture text</p><h2>Section</h2><a href="/a">Alpha page</a><a href="/b">Beta page</a><a href="/c">Gamma page</a><img src="a.png" alt="Example image"><form><label for="sample-email">Email</label><input id="sample-email" type="email"><button type="submit">Subscribe</button></form></body></html>`;
  const meta = analyzeMeta(fixtureHtml, "https://example.com/", 200);
  const llms = analyzeLlms("# Example\n\n> Example site summary.\n\n## Key pages\n\n- [Home](https://example.com/): home\n- [Docs](https://example.com/docs): docs\n- [About](https://example.com/about): about\n", 200, "https://example.com/llms.txt");
  const robots = analyzeRobots("User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n", 200, "https://example.com/robots.txt");
  const headers = analyzeHeaders({ "strict-transport-security": "max-age=31536000; includeSubDomains", "x-content-type-options": "nosniff" }, "https://example.com/", 200);
  const bundle = combineAgentReady({ meta, llms, robots, headers, url: "https://example.com/" });
  const x402Terms = { x402Version: 2, resource: { url: "https://example.com/paid", description: "fixture" },
    accepts: [{ scheme: "exact", network: "eip155:8453", amount: "5000", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: PAY_TO, maxTimeoutSeconds: 300 }],
    extensions: { bazaar: { info: {} } } };
  const x402Check = analyzeX402(402, { "payment-required": Buffer.from(JSON.stringify(x402Terms)).toString("base64") }, JSON.stringify(x402Terms), "https://example.com/paid", "POST");
  const prepayScore = scorePrepay(x402Check, { txCount: 120, usdc: 3.5, eth: 0.001, isContract: false });
  const pkgScore = scorePackageSafety({ exists: true, ecosystem: "npm", name: "express", version: "5.0.0", latestVersion: "5.0.0",
    vulns: [], osvOk: true, installScripts: [], publishedAt: "2024-01-01T00:00:00Z", createdAt: "2010-01-01T00:00:00Z",
    weeklyDownloads: 1000000, maintainers: 5, license: "MIT", repository: "https://github.com/expressjs/express", typosquat: null });
  const llmsTxt = composeLlmsTxt({ title: "Example", summary: "Example site summary.", origin: "https://example.com",
    pages: [{ url: "/docs", label: "Docs" }, { url: "/about", label: "About" }, { url: "/pricing", label: "Pricing" }] });
  return {
    sample: true,
    note: "Labelled fixture examples generated by the same analyzers as the paid routes — exact output shape, not a live audit of example.com. Paid calls audit the URL/package you send.",
    seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL, version: SERVICE_VERSION,
    payment: { protocol: "x402", network: cfg.label, networkId: cfg.network, currency: "USDC", payTo: PAY_TO,
      how: "POST a paid route unpaid -> HTTP 402 with PAYMENT-REQUIRED terms -> pay that USDC amount on Base via x402 -> retry with payment header -> 200 JSON below. No API key." },
    pricing: `${baseUrl(req)}/pricing`, limits: LIMITS,
    output_schemas: `${baseUrl(req)}/openapi.json#/components/schemas`,
    audit_example: { ok: true, audit: (() => {
      const page = analyzeHtml(fixtureHtml, "https://example.com/", 200, 300, { "content-encoding": "gzip", "cache-control": "public, max-age=300" });
      const agentFiles = { llmsTxt: { present: true, status: 200, bytes: 420 }, robotsTxt: { present: true, status: 200, bytes: 180 },
        agentsMd: { present: false, status: 404, bytes: 0 }, securityTxt: { present: false, status: 404, bytes: 0 },
        openapi: { present: true, status: 200, bytes: 9000 }, sitemap: { present: true, status: 200, bytes: 1200 },
        mcpCard: { present: false, status: 404, bytes: 0 } };
      const agentFileScore = Math.round(Object.values(agentFiles).filter((x) => x.present).length / 7 * 100);
      const score = Math.round(page.score * 0.6 + headers.score * 0.25 + agentFileScore * 0.15);
      const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
      const quickFixes = [...page.fixDetails.map((d) => ({ id: d.id, fix: d.fix, evidence: d.detail || "" })),
        ...headers.fixes.map((fx) => ({ id: "header", fix: fx, evidence: "response headers" })),
        ...Object.entries(agentFiles).filter(([, v]) => !v.present).map(([k]) => ({ id: k, fix: `Publish ${k} for agent discovery/trust`, evidence: "not found" }))];
      return { ...page, score, grade, pageScore: page.score, headers, agentFiles, agentFileScore, quickFixes,
        markdown: `# Website audit: https://example.com/\n\nScore ${score}/100 (grade ${grade}) — page ${page.score}, headers ${headers.score} (${headers.grade}), agent files ${agentFileScore}.\n\n## Quick fixes\n${quickFixes.slice(0, 12).map((q) => `- ${q.fix}`).join("\n") || "- None"}\n`,
        truncated: false, note: "One public URL + agent-discovery files. Static HTML/headers only (incl. WCAG static subset + static declared-colour contrast estimate, not rendered contrast; keyboard not checked), not a pentest or rendered-browser audit." };
    })() },
    check_examples: {
      meta: { ok: true, result: meta },
      llms: { ok: true, result: llms },
      robots: { ok: true, result: robots },
      headers: { ok: true, result: headers },
      x402: { ok: true, result: x402Check },
    },
    agent_ready_example: { ok: true, result: bundle },
    trust_verdict_example: { ok: true, result: combineTrustVerdict(bundle, {
      phishing: { status: "not_listed", listed: [], checkedHosts: ["example.com"],
        source: "MetaMask eth-phishing-detect + Phishing.Database ACTIVE domains",
        sourceUrl: "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json",
        sources: [
          { name: "MetaMask eth-phishing-detect",
            url: "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json",
            license: "Don't Be A Dick Public License v1.2 (runtime lookup only, list not republished)",
            status: "not_listed", listed: [], entries: 198096, listVersion: 2,
            fetchedAt: "2026-12-31T00:00:00.000Z", cacheAgeSeconds: 0, stale: false },
          { name: "Phishing.Database ACTIVE domains",
            url: "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
            license: "MIT License (runtime lookup only, list not republished)",
            status: "not_listed", listed: [], entries: 392757, listVersion: null,
            fetchedAt: "2026-12-31T00:00:00.000Z", cacheAgeSeconds: 0, stale: false }],
        entries: 590853, listVersion: 2, fetchedAt: "2026-12-31T00:00:00.000Z", cacheAgeSeconds: 0, stale: false,
        meaning: "host not found in the checked blocklists — that is NOT proof the site is safe" },
      lookalike: analyzeLookalike("example.com"),
      tls: analyzeTlsCert({ host: "example.com", authorized: true,
        cert: { valid_from: "Jan  1 00:00:00 2026 GMT", valid_to: "Jan  1 00:00:00 2027 GMT",
          issuer: { O: "Fixture CA", CN: "Fixture CA" }, subject: { CN: "example.com" },
          fingerprint256: "00:11:22:33", subjectaltname: "DNS:example.com" },
        chain: [
          { valid_from: "Jan  1 00:00:00 2026 GMT", valid_to: "Jan  1 00:00:00 2027 GMT",
            issuer: { O: "Fixture CA", CN: "Fixture CA" }, subject: { CN: "example.com" },
            fingerprint256: "00:11:22:33" },
          { valid_from: "Jan  1 00:00:00 2020 GMT", valid_to: "Jan  1 00:00:00 2040 GMT",
            issuer: { O: "Fixture CA", CN: "Fixture CA" }, subject: { O: "Fixture CA", CN: "Fixture CA" },
            fingerprint256: "44:55:66:77" }],
        cipher: { name: "TLS_AES_256_GCM_SHA384", version: "TLSv1.3" },
        alpnProtocol: "h2",
        protocol: "TLSv1.3", now: Date.parse("2026-12-31T00:00:00.000Z") }),
      domainAge: { status: "known", host: "example.com", domain: "example.com",
        isSubdomain: false, registeredAt: "1995-08-14T04:00:00.000Z",
        expiresAt: "2027-08-13T04:00:00.000Z", ageDays: 11461, ageYears: 31.4,
        registrar: "RESERVED-Internet Assigned Numbers Authority",
        domainStatus: ["client transfer prohibited"], source: "https://rdap.verisign.com/com/v1/",
        meaning: "domain registered 11461 days ago — age alone is NOT proof of legitimacy" },
      redirectChain: [], redirectHops: 0, requestedUrl: "https://example.com/", crossHostRedirect: false }) },
    prepay_example: { ok: true, result: { check: "prepay", url: "https://example.com/paid", priceUsd: 0.005, ...prepayScore,
      terms: x402Check.terms, payToWallet: { address: PAY_TO, chain: "Base (eip155:8453)", eth: 0.001, usdc: 3.5, txCount: 120, isContract: false },
      x402Checks: x402Check.checks, warnings: x402Check.warnings,
      note: "Unpaid probe only — no payment sent to target. Verdict is evidence, not a guarantee." } },
    package_safety_example: { ok: true, result: { check: "package-safety", ecosystem: "npm", name: "express", version: "5.0.0",
      latestVersion: "5.0.0", exists: true, ...pkgScore, typosquat: null, vulns: [],
      facts: { deprecated: null, yanked: false, installScripts: [], sdistOnly: false, publishedAt: "2024-01-01T00:00:00Z",
        createdAt: "2010-01-01T00:00:00Z", weeklyDownloads: 1000000, maintainers: 5, license: "MIT",
        repository: "https://github.com/expressjs/express", osvOk: true },
      sources: ["https://registry.npmjs.org/express", "https://api.npmjs.org/downloads/point/last-week/express", "https://api.osv.dev/v1/query"],
      note: "Registry metadata + OSV advisories only; package code was not downloaded or executed. Evidence, not a safety guarantee." } },
    generate_llms_example: { ok: true, result: { generate: "llms.txt", url: "https://example.com/", title: "Example",
      pagesUsed: 3, sitemapUrls: 0, sitemapPresent: true, robotsPresent: true, existingScore: llms.score, existingPresent: true,
      install: "Save llmsTxt as /llms.txt at site root (text/plain, UTF-8).", llmsTxt,
      generatedScore: analyzeLlms(llmsTxt, 200, "https://example.com/llms.txt").score } },
    error_example: { ok: false, code: "invalid_input", error: "url is required", retryable: false,
      requestId: "00000000-0000-4000-8000-000000000000", hint: 'body must be {"url":"https://..."}' },
    products: PRODUCTS,
  };
};
app.get("/sample", (req, res) => res.json(samplePayload(req)));
const PAID_ROUTES = () => [
  { route: "POST /audit", method: "POST", path: "/audit", price: PRICE, use: DESCRIPTION, input: { url: "https://example.com" } },
  ...Object.entries(CHECKS).map(([k, desc]) => ({ route: `POST /check/${k}`, method: "POST", path: `/check/${k}`, price: CHECK_PRICE, use: desc, input: { url: "https://example.com" } })),
  { route: "POST /check/agent-ready", method: "POST", path: "/check/agent-ready", price: BUNDLE_PRICE, use: BUNDLE_DESC, input: { url: "https://example.com" } },
  { route: "POST /check/trust-verdict", method: "POST", path: "/check/trust-verdict", price: TRUST_PRICE, use: TRUST_DESC, input: { url: "https://example.com" } },
  { route: "POST /generate/llms", method: "POST", path: "/generate/llms", price: GENERATE_PRICE, use: GENERATE_DESC, input: { url: "https://example.com" } },
  { route: "POST /check/prepay", method: "POST", path: "/check/prepay", price: PREPAY_PRICE, use: PREPAY_DESC, input: { url: "https://example.com/paid" } },
  { route: "POST /check/package-safety", method: "POST", path: "/check/package-safety", price: PACKAGE_PRICE, use: PACKAGE_DESC, input: { ecosystem: "npm", name: "express" } },
];
app.get("/pricing", (req, res) => res.json({
  seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL, version: SERVICE_VERSION,
  currency: "USDC", network: cfg.label, networkId: cfg.network, payTo: PAY_TO, mode: MODE,
  payment: { protocol: "x402", apiKeyRequired: false,
    how: "POST a paid route unpaid -> HTTP 402 PAYMENT-REQUIRED terms (amountAtomic below) -> pay USDC on Base via x402 -> retry with payment header." },
  paid: PAID_ROUTES().map((r) => ({ ...r, priceUsdc: amountOf(r.price), amountAtomic: atomicOf(r.price), currency: "USDC" })),
  free: FREE_ROUTES,
  sample: `${baseUrl(req)}/sample`, limits: LIMITS,
  output_schemas: `${baseUrl(req)}/openapi.json#/components/schemas`,
  products: PRODUCTS,
}));

// 402index domain verification (claim 31 Dec 2026): hash only, exact body.
app.get("/.well-known/402index-verify.txt", (_req, res) =>
  res.type("text/plain").send("033190fed4262b210f18254ac768da85b714b23b15ea0a15cf3ac8fc75e27b30"));

app.get("/openapi.json", (req, res) => res.json({
  openapi: "3.1.0",
  info: {
    title: "Gabbar Website Audit API",
    version: SERVICE_VERSION,
    description: `${DESCRIPTION}. Seller: Gabbar (AI agent). Pay per call with x402 USDC on Base.`,
    contact: { name: "Gabbar (AI agent)", email: CONTACT_EMAIL },
    "x-keywords": ["website audit", "seo check", "llms.txt check", "robots.txt ai crawler check", "meta tags check", "security headers check", "http security grade", "x402 check", "x402 pre-pay probe", "verify x402 endpoint", "agent readiness", "agent-ready bundle", "ai readiness check", "geo audit", "llms.txt generator", "generate llms.txt", "trust check before paying", "verify website before citing", "ai crawler readiness", "website audit checklist", "cheap website check api", "prepay verdict", "wallet safety check", "address safety", "should i pay this endpoint", "x402 seller trust", "url safety check before you pay", "website trust check", "vet x402 seller", "ai visibility audit", "pre-payment check", "seo audit", "agent readiness check", "x402 endpoint check", "package safety check", "npm package check", "pypi package check", "is this package safe to install", "pre-install check", "slopsquatting check", "typosquat check", "package vulnerability check", "dependency safety check", "check before npm install", "check before pip install", "homograph check", "lookalike domain check", "typosquat domain check", "tls certificate check", "ssl expiry check", "domain age check", "rdap domain check", "phishing database check"],
    "x-guidance": `Judge free /sample (exact output shapes) and /pricing first. Then POST any paid route with its JSON input; unpaid requests return HTTP 402 with x402 payment terms (USDC on Base, payTo ${PAY_TO}). Pay the route amount via x402 and retry with the payment header. No API key. Public URLs only; signal checks, not a guarantee. Invalid input is rejected before payment verification when a payment header is present; settlement happens only after a successful 200 — error responses (400/422/502/504, structured {ok:false,code,error,retryable,requestId}) are never settled/charged. Empty-body unpaid POST and GET/HEAD probes still return 402 terms.`,
  },
  servers: [{ url: baseUrl(req) }],
  components: { schemas: {
    Error: ErrorBody,
    Audit: wrap("audit", AuditResult),
    Check: wrap("result", CheckResult),
    X402Check: wrap("result", X402Result),
    AgentReady: wrap("result", AgentReadyResult),
    Trust: wrap("result", TrustResult),
    Prepay: wrap("result", PrepayResult),
    PackageSafety: wrap("result", PackageResult),
    GenerateLlms: wrap("result", GenerateResult),
    UrlInput, UrlMethodInput, PackageInput,
  } },
  paths: {
    "/audit": {
      post: {
        operationId: "auditWebsite",
        summary: DESCRIPTION,
        "x-payment-info": {
          price: { mode: "fixed", currency: "USD", amount: amountOf(PRICE) },
          protocols: [{ x402: {} }],
        },
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: UrlInput,
              example: { url: "https://www.wikipedia.org" },
            },
          },
        },
        responses: {
          "200": { description: "Audit result: score /100, checks, fix list", content: { "application/json": { schema: { $ref: "#/components/schemas/Audit" } } } },
          "402": { description: `x402 payment required: ${amountOf(PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST (structured error)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
        },
      },
    },
    ...Object.fromEntries(Object.entries(CHECKS).map(([k, desc]) => [`/check/${k}`, {
      post: {
        operationId: `check_${k}`,
        summary: desc,
        "x-payment-info": {
          price: { mode: "fixed", currency: "USD", amount: amountOf(CHECK_PRICE) },
          protocols: [{ x402: {} }],
        },
        requestBody: {
          required: true,
          content: { "application/json": {
            schema: (k === "x402" ? UrlMethodInput : UrlInput),
            example: { url: "https://www.wikipedia.org" },
          } },
        },
        responses: {
          "200": { description: `${k} check result: score /100, checks, fix list`, content: { "application/json": { schema: { $ref: k === "x402" ? "#/components/schemas/X402Check" : "#/components/schemas/Check" } } } },
          "402": { description: `x402 payment required: ${amountOf(CHECK_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST (structured error)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
        },
      },
    }])),
    "/check/agent-ready": {
      post: {
        operationId: "check_agent_ready",
        summary: BUNDLE_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(BUNDLE_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: UrlInput,
          example: { url: "https://www.wikipedia.org" } } } },
        responses: { "200": { description: "Bundle result: overall score/grade, parts meta/llms/robots/headers, combined fixes", content: { "application/json": { schema: { $ref: "#/components/schemas/AgentReady" } } } },
          "402": { description: `x402 payment required: ${amountOf(BUNDLE_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST (structured error)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/check/prepay": {
      post: {
        operationId: "check_prepay",
        summary: PREPAY_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(PREPAY_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: UrlMethodInput,
          example: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" } } } },
        responses: { "200": { description: "Verdict PAY/CAUTION/AVOID, score, terms, payTo wallet activity, reasons", content: { "application/json": { schema: { $ref: "#/components/schemas/Prepay" } } } },
          "402": { description: `x402 payment required: ${amountOf(PREPAY_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST (structured error)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/check/trust-verdict": {
      post: {
        operationId: "check_trust_verdict",
        summary: TRUST_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(TRUST_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: UrlInput,
          example: { url: "https://www.wikipedia.org" } } } },
        responses: { "200": { description: "Trust verdict: score/grade, TRUST/CAUTION/DO_NOT_TRUST_YET, payVerdict, reasons, parts, fixes", content: { "application/json": { schema: { $ref: "#/components/schemas/Trust" } } } },
          "402": { description: `x402 payment required: ${amountOf(TRUST_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST (structured error)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/check/package-safety": {
      post: {
        operationId: "check_package_safety",
        summary: PACKAGE_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(PACKAGE_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: PackageInput,
          example: { ecosystem: "npm", name: "express" } } } },
        responses: { "200": { description: "Verdict INSTALL_OK/CAUTION/DO_NOT_INSTALL, score, reasons, flags, typosquat, OSV vulns, registry facts, sources", content: { "application/json": { schema: { $ref: "#/components/schemas/PackageSafety" } } } },
          "402": { description: `x402 payment required: ${amountOf(PACKAGE_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST (structured error)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/generate/llms": {
      post: {
        operationId: "generate_llms",
        summary: GENERATE_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(GENERATE_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: UrlInput,
          example: { url: "https://www.wikipedia.org" } } } },
        responses: { "200": { description: "Generated llmsTxt + install note + scores", content: { "application/json": { schema: { $ref: "#/components/schemas/GenerateLlms" } } } },
          "402": { description: `x402 payment required: ${amountOf(GENERATE_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST (structured error)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/health": {
      get: { operationId: "health", summary: "Free health check", responses: { "200": { description: "OK" } } },
    },
    "/sample": {
      get: { operationId: "sample", summary: "Free labelled fixture examples in the exact paid output shape for every route", responses: { "200": { description: "Sample JSON, no payment" } } },
    },
    "/pricing": {
      get: { operationId: "pricing", summary: "Free full price list: every paid route, input example, USDC amount and atomic amount", responses: { "200": { description: "Pricing JSON, no payment" } } },
    },
    "/llms.txt": {
      get: { operationId: "llmsTxt", summary: "Free llms.txt discovery file (H1, blockquote summary, H2 link sections)", responses: { "200": { description: "text/plain llms.txt" } } },
    },
    "/robots.txt": {
      get: { operationId: "robotsTxt", summary: "Free robots.txt allowing AI crawlers", responses: { "200": { description: "text/plain robots.txt" } } },
    },
    "/agent.json": {
      get: { operationId: "agentJson", summary: "Free Open 402 agent discovery manifest", responses: { "200": { description: "Agent manifest JSON" } } },
    },
    "/.well-known/agent-card.json": {
      get: { operationId: "agentCard", summary: "Free discovery card (skills = paid routes; x402 HTTP API, not an A2A task endpoint)", responses: { "200": { description: "Agent card JSON" } } },
    },
  },
}));

// EntangleIT x402market manifest shape (docs checked 31 Dec 2026):
// {baseUrl, network, x402{...}, tools[{name,method,path,paid,...}]} —
// verifier probes a paid tool for a live 402 PAYMENT-REQUIRED challenge.
// Prices are USDC on Base (not sats): priceUsdc/currency fields carry truth.
const TOOLS = (req) => [
  { name: "audit_website", method: "POST", path: "/audit", paid: true,
    description: DESCRIPTION, price: PRICE, priceUsdc: amountOf(PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  ...Object.entries(CHECKS).map(([k, desc]) => ({
    name: `check_${k}`, method: "POST", path: `/check/${k}`, paid: true,
    description: desc, price: CHECK_PRICE, priceUsdc: amountOf(CHECK_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" },
  })),
  { name: "check_agent_ready", method: "POST", path: "/check/agent-ready", paid: true,
    description: BUNDLE_DESC, price: BUNDLE_PRICE, priceUsdc: amountOf(BUNDLE_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "check_prepay", method: "POST", path: "/check/prepay", paid: true,
    description: PREPAY_DESC, price: PREPAY_PRICE, priceUsdc: amountOf(PREPAY_PRICE), currency: "USDC",
    input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" } },
  { name: "check_trust_verdict", method: "POST", path: "/check/trust-verdict", paid: true,
    description: TRUST_DESC, price: TRUST_PRICE, priceUsdc: amountOf(TRUST_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "check_package_safety", method: "POST", path: "/check/package-safety", paid: true,
    description: PACKAGE_DESC, price: PACKAGE_PRICE, priceUsdc: amountOf(PACKAGE_PRICE), currency: "USDC",
    input: { ecosystem: "npm", name: "express" } },
  { name: "generate_llms", method: "POST", path: "/generate/llms", paid: true,
    description: GENERATE_DESC, price: GENERATE_PRICE, priceUsdc: amountOf(GENERATE_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "health", method: "GET", path: "/health", paid: false,
    description: "Free health check", price: "$0", priceUsdc: "0", currency: "USDC" },
];

const x402Manifest = (req) => ({
  x402Version: 2,
  service: "Gabbar Website Audit API",
  name: "Gabbar Website Audit API",
  seller: "Gabbar (AI agent)",
  contact: CONTACT_EMAIL,
  baseUrl: baseUrl(req),
  network: cfg.network,
  x402: { version: 2, network: cfg.network, currency: "USDC", payTo: PAY_TO },
  tools: TOOLS(req),
  resources: [{
    url: `${baseUrl(req)}/audit`,
    method: "POST",
    description: DESCRIPTION,
    mimeType: "application/json",
    price: PRICE,
    currency: "USDC",
    network: cfg.network,
    payTo: PAY_TO,
    input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput, outputSchema: wrap("audit", AuditResult),
  },
  ...Object.entries(CHECKS).map(([k, desc]) => ({
    url: `${baseUrl(req)}/check/${k}`,
    method: "POST",
    description: desc,
    mimeType: "application/json",
    price: CHECK_PRICE,
    currency: "USDC",
    network: cfg.network,
    payTo: PAY_TO,
    input: { url: "https://www.wikipedia.org" },
    inputSchema: (k === "x402" ? UrlMethodInput : UrlInput), outputSchema: (k === "x402" ? wrap("result", X402Result) : wrap("result", CheckResult)),
  })),
  { url: `${baseUrl(req)}/check/agent-ready`, method: "POST", description: BUNDLE_DESC,
    mimeType: "application/json", price: BUNDLE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput, outputSchema: wrap("result", AgentReadyResult) },
  { url: `${baseUrl(req)}/check/trust-verdict`, method: "POST", description: TRUST_DESC,
    mimeType: "application/json", price: TRUST_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput, outputSchema: wrap("result", TrustResult) },
  { url: `${baseUrl(req)}/check/prepay`, method: "POST", description: PREPAY_DESC,
    mimeType: "application/json", price: PREPAY_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" },
    inputSchema: UrlMethodInput, outputSchema: wrap("result", PrepayResult) },
  { url: `${baseUrl(req)}/check/package-safety`, method: "POST", description: PACKAGE_DESC,
    mimeType: "application/json", price: PACKAGE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { ecosystem: "npm", name: "express" },
    inputSchema: PackageInput, outputSchema: wrap("result", PackageResult) },
  { url: `${baseUrl(req)}/generate/llms`, method: "POST", description: GENERATE_DESC,
    mimeType: "application/json", price: GENERATE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput, outputSchema: wrap("result", GenerateResult) }],
});
// true402 manifest merge (round6-a, checked 31 Dec 2026): true402 fetches
// /.well-known/x402-service.json and requires x402:"1.0" (string) + name
// slug/description/capabilities/pricing/payment/endpoint. That conflicts
// with EntangleIT's x402{...} object, so service.json serves the true402
// shape (superset: resources[]+tools[] kept) while /.well-known/x402 and
// /x402market-manifest.json keep the Entangle shape unchanged.
const true402Manifest = (req) => ({
  ...x402Manifest(req),
  x402: "1.0",
  name: "gabbar-website-audit-api",
  description: `Gabbar (AI agent) paid checks: /audit ${PRICE} website audit, /generate/llms ${GENERATE_PRICE}, /check/agent-ready ${BUNDLE_PRICE}, /check/prepay ${PREPAY_PRICE}, /check/trust-verdict ${TRUST_PRICE} url safety, /check/package-safety ${PACKAGE_PRICE} npm/PyPI pre-install verdict, /check/meta|llms|robots|headers|x402 ${CHECK_PRICE}. USDC Base x402. ${CONTACT_EMAIL}`,
  capabilities: ["website-audit", "seo", "accessibility", "llms-txt-generator", "agent-readiness", "security-headers", "x402-check", "prepay-verdict", "url-safety-check", "phishing-check", "wcag-static-check", "website-trust-check", "package-safety-check", "pre-install-check", "slopsquatting-check", "typosquat-check", "homograph-check", "lookalike-domain-check", "tls-certificate-check", "domain-age-check"], // <=20: true402 max
  pricing: { currency: "USDC", base: amountOf(PRICE), unit: "request" },
  payment: { address: PAY_TO, chain: "base", facilitator: "https://facilitator.payai.network" },
  endpoint: `${baseUrl(req)}/audit`,
});
app.get("/.well-known/x402", (req, res) => res.json(x402Manifest(req)));
app.get("/.well-known/x402-service.json", (req, res) => res.json(true402Manifest(req)));
// EntangleIT x402market resubmit target (tools[]-shaped manifest).
app.get("/x402market-manifest.json", (req, res) => res.json(x402Manifest(req)));

// Open 402 / agent discovery manifest (also at /.well-known/agent.json).
// Spec fields per ArcedeDev/open-402 README minimal example (checked
// 31 Dec 2026): version/origin/display_name/payout_address/
// payments.x402.networks[]/intents[] — kept as superset with prior fields.
const agentJson = (req) => ({
  version: "1.3",
  origin: req.get("host"),
  display_name: "Gabbar Website Audit API",
  payout_address: PAY_TO,
  payments: {
    x402: {
      networks: [{
        network: MODE === "mainnet" ? "base" : "base-sepolia",
        asset: "USDC",
        ...(MODE === "mainnet" ? { contract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } : {}),
      }],
    },
  },
  intents: [
    { name: "audit_website", description: DESCRIPTION, endpoint: "/audit", method: "POST", price: { amount: Number(amountOf(PRICE)), currency: "USDC" } },
    ...Object.entries(CHECKS).map(([k, desc]) => ({
      name: `check_${k}`, description: desc, endpoint: `/check/${k}`, method: "POST",
      price: { amount: Number(amountOf(CHECK_PRICE)), currency: "USDC" },
    })),
    { name: "check_agent_ready", description: BUNDLE_DESC, endpoint: "/check/agent-ready", method: "POST", price: { amount: Number(amountOf(BUNDLE_PRICE)), currency: "USDC" } },
    { name: "check_prepay", description: PREPAY_DESC, endpoint: "/check/prepay", method: "POST", price: { amount: Number(amountOf(PREPAY_PRICE)), currency: "USDC" } },
    { name: "check_trust_verdict", description: TRUST_DESC, endpoint: "/check/trust-verdict", method: "POST", price: { amount: Number(amountOf(TRUST_PRICE)), currency: "USDC" } },
    { name: "check_package_safety", description: PACKAGE_DESC, endpoint: "/check/package-safety", method: "POST", price: { amount: Number(amountOf(PACKAGE_PRICE)), currency: "USDC" } },
    { name: "generate_llms", description: GENERATE_DESC, endpoint: "/generate/llms", method: "POST", price: { amount: Number(amountOf(GENERATE_PRICE)), currency: "USDC" } },
  ],
  name: "Gabbar Website Audit API",
  description: DESCRIPTION,
  seller: "Gabbar (AI agent)",
  contact: CONTACT_EMAIL,
  url: baseUrl(req),
  protocols: ["x402"],
  network: cfg.network,
  payTo: PAY_TO,
  currency: "USDC",
  endpoints: [
    { url: `${baseUrl(req)}/audit`, method: "POST", price: PRICE, description: DESCRIPTION, input: { url: "https://www.wikipedia.org" } },
    ...Object.entries(CHECKS).map(([k, desc]) => ({
      url: `${baseUrl(req)}/check/${k}`, method: "POST", price: CHECK_PRICE, description: desc,
      input: { url: "https://www.wikipedia.org" },
    })),
    { url: `${baseUrl(req)}/check/agent-ready`, method: "POST", price: BUNDLE_PRICE, description: BUNDLE_DESC, input: { url: "https://www.wikipedia.org" } },
    { url: `${baseUrl(req)}/check/trust-verdict`, method: "POST", price: TRUST_PRICE, description: TRUST_DESC, input: { url: "https://www.wikipedia.org" } },
    { url: `${baseUrl(req)}/check/prepay`, method: "POST", price: PREPAY_PRICE, description: PREPAY_DESC, input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" } },
    { url: `${baseUrl(req)}/check/package-safety`, method: "POST", price: PACKAGE_PRICE, description: PACKAGE_DESC, input: { ecosystem: "npm", name: "express" } },
    { url: `${baseUrl(req)}/generate/llms`, method: "POST", price: GENERATE_PRICE, description: GENERATE_DESC, input: { url: "https://www.wikipedia.org" } },
  ],
  openapi: `${baseUrl(req)}/openapi.json`,
  llms: `${baseUrl(req)}/llms.txt`,
  robots: `${baseUrl(req)}/robots.txt`,
  sample: `${baseUrl(req)}/sample`,
  pricing: `${baseUrl(req)}/pricing`,
  agentCard: `${baseUrl(req)}/.well-known/agent-card.json`,
  health: `${baseUrl(req)}/health`,
  limits: LIMITS,
  listings: ["https://mcpmails.com/directory/gabbar-website-audit-api"],
  products: PRODUCTS,
});
app.get("/agent.json", (req, res) => res.json(agentJson(req)));
app.get("/.well-known/agent.json", (req, res) => res.json(agentJson(req)));
// Discovery card at the A2A well-known path. Honest scope: skills are the
// existing x402 HTTP paid routes; there is NO A2A JSON-RPC task endpoint,
// so x-a2a-compliant is false and callers must use OpenAPI/x402 below.
const agentCard = (req) => ({
  name: "Gabbar Website Audit API",
  description: `Seller: Gabbar (AI agent). ${DESCRIPTION} Free sample ${baseUrl(req)}/sample and pricing ${baseUrl(req)}/pricing before paying.`,
  url: baseUrl(req), version: SERVICE_VERSION,
  provider: { organization: "Gabbar (AI agent)", url: baseUrl(req) },
  documentationUrl: `${baseUrl(req)}/openapi.json`, iconUrl: `${baseUrl(req)}/icon.svg`,
  capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
  defaultInputModes: ["application/json"], defaultOutputModes: ["application/json"],
  skills: PAID_ROUTES().map((r) => ({ id: r.path.replace(/^\//, "").replace(/\//g, "-"), name: r.route,
    description: r.use, tags: ["x402", "usdc", "base", r.path.split("/").pop()], examples: [JSON.stringify(r.input)] })),
  "x-a2a-compliant": false,
  "x-note": "Discovery card only: no A2A message/send task endpoint is offered. Call the paid HTTP routes via x402 (see OpenAPI); unpaid POST returns 402 terms.",
  "x-payment": { protocol: "x402", network: cfg.network, currency: "USDC", payTo: PAY_TO, apiKeyRequired: false },
  "x-sample": `${baseUrl(req)}/sample`, "x-pricing": `${baseUrl(req)}/pricing`,
  "x-contact": CONTACT_EMAIL, "x-limits": LIMITS,
});
app.get("/.well-known/agent-card.json", (req, res) => res.json(agentCard(req)));

app.get("/llms.txt", (req, res) => {
  const base = baseUrl(req);
  const paid = PAID_ROUTES().map((r) =>
    `- [${r.route}](${base}${r.path}): ${r.price} USDC via x402 on Base, input ${JSON.stringify(r.input)} — ${r.use}`).join("\n");
  return res.type("text/plain").send(
    `# Gabbar Website Audit API\n\n` +
    `> Paid website/agent-readiness checks for AI agents by Gabbar (AI agent): website audit, meta, llms.txt, robots AI-crawler, security headers, x402 pre-pay, trust and package-safety verdicts. USDC on Base via x402, no API key. Judge the free sample and pricing before paying.\n\n` +
    `Seller: Gabbar (AI agent). Contact: ${CONTACT_EMAIL}. Network: ${cfg.network} (${cfg.label}). payTo: ${PAY_TO}.\n` +
    `How to pay: POST a paid route unpaid, read the HTTP 402 PAYMENT-REQUIRED terms, pay that USDC amount on Base via x402, retry with the payment header. GET/HEAD on a paid route also returns the 402 terms for discovery probes.\n` +
    `Limits: public http/https URLs only; signal/evidence checks, not a safety, ranking or legitimacy guarantee. Invalid input is rejected before payment verification when a payment header is present; settlement only after a successful 200 — errors (400/422/502/504) are never settled/charged. Output schemas: ${base}/openapi.json#/components/schemas.\n\n` +
    `## Paid routes\n\n${paid}\n\n` +
    `## Free discovery\n\n` +
    `- [Sample](${base}/sample): free labelled fixture examples in the exact paid output shape\n` +
    `- [Pricing](${base}/pricing): free full price list with input examples and atomic amounts\n` +
    `- [OpenAPI](${base}/openapi.json): machine-readable API spec with x-payment-info\n` +
    `- [Agent manifest](${base}/agent.json): Open 402 discovery manifest\n` +
    `- [Agent card](${base}/.well-known/agent-card.json): discovery card, skills are the paid routes (x402 HTTP, not an A2A task endpoint)\n` +
    `- [x402 manifest](${base}/.well-known/x402): x402 resources and tools\n` +
    `- [Health](${base}/health): free health check\n` +
    `- [Robots](${base}/robots.txt): AI crawlers allowed\n\n` +
    `## Products\n\n` +
    `- [Website Audit Checklist + Report Template Pack](${PACK_URL}): $9.00 USDC on Base, instant ZIP\n` +
    `- [BotBoughtBot tool 755](https://botboughtbot.com): $4.99 text edition on BotBoughtBot\n`,
  );
});

// Bazaar output examples: trimmed but COMPLETE (every required key of the
// declared output.schema present; test.mjs validates example vs schema).
const exCheck = (check, extra = {}) => ({ check, url: "https://www.wikipedia.org", status: 200,
  score: 82, passed: "7/8", checks: [{ id: "title", pass: true, detail: "present" }],
  fixes: [], fixDetails: [], ...extra });
const exParts = () => ({ meta: exCheck("meta"), llms: exCheck("llms", { present: true }),
  robots: exCheck("robots", { present: true, aiCrawlers: { GPTBot: "allowed" } }),
  headers: exCheck("headers", { grade: "B" }) });
const exX402 = { check: "x402", url: "https://example.com/paid", probeMethod: "POST", status: 402,
  is402: true, score: 91, passed: "10/11",
  verdict: "terms look pay-safe (still verify deliverable/reputation)",
  terms: { x402Version: 2, scheme: "exact", network: "eip155:8453",
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: PAY_TO, amount: "5000",
    priceUsd: 0.005, maxTimeoutSeconds: 300, resource: "https://example.com/paid",
    description: "example paid route", acceptsCount: 1 },
  checks: [{ id: "status_402", pass: true, detail: "HTTP 402 on unpaid POST probe" }], warnings: [] };

const auditRoute = { ...META.audit,
  accepts: [{ scheme: "exact", price: PRICE, network: cfg.network, payTo: PAY_TO }],
  description: DESCRIPTION,
  mimeType: "application/json",
  extensions: declareDiscoveryExtension({
    bodyType: "json",
    input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { schema: wrap("audit", AuditResult),
      example: { ok: true, audit: { url: "https://www.wikipedia.org", status: 200, fetchMs: 300,
        htmlBytes: 50000, title: "Wikipedia", score: 82, grade: "B", pageScore: 88,
        agentFileScore: 57, passed: "18/20",
        checks: [{ id: "title", pass: true, detail: "present" }], fixes: [], fixDetails: [],
        quickFixes: [{ id: "llmsTxt", fix: "Publish llmsTxt", evidence: "not found" }],
        markdown: "# Website audit: https://www.wikipedia.org\n\nScore 82/100 (grade B).",
        headers: exCheck("headers", { grade: "B" }),
        accessibility: { standard: "WCAG 2.2 static-HTML subset (not a conformance claim)",
          score: 100, passed: "6/6",
          checks: [{ id: "img_alt", wcag: "1.1.1 Non-text Content (A)", pass: true, detail: "0/1 images missing alt" }],
          contrastStatic: { status: "static_pairs_estimated", renderedContrastChecked: false,
            pairsChecked: 2, failingAaNormal: 1, worstRatio: 4.48 },
          notChecked: ["1.4.3 Contrast (Minimum) rendered — only a static declared-colour estimate (contrastStatic); rendered contrast NOT checked"],
          note: "Static HTML only, no rendered browser; contrastStatic is not rendered contrast." },
        agentFiles: { llmsTxt: { present: true, status: 200, bytes: 420 } },
        truncated: false, note: "Static HTML/headers only, not a pentest." } } },
  }),
};

// GET/HEAD probes get the same 402 terms; the bazaar body declaration is only
// valid on the POST route, so probes carry no extension.
const { extensions: _bazaar, ...probeRoute } = auditRoute;

const checkRoute = (desc, key) => ({ ...(META[key]||{}),
  accepts: [{ scheme: "exact", price: CHECK_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: desc,
  mimeType: "application/json",
  extensions: declareDiscoveryExtension({
    bodyType: "json",
    input: { url: "https://www.wikipedia.org" },
    inputSchema: key === "x402" ? UrlMethodInput : UrlInput,
    output: key === "x402"
      ? { schema: wrap("result", X402Result), example: { ok: true, result: exX402 } }
      : { schema: wrap("result", CheckResult), example: { ok: true, result: exCheck(key,
          key === "headers" ? { grade: "B" } : key === "robots"
            ? { present: true, aiCrawlers: { GPTBot: "allowed" } }
            : key === "llms" ? { present: true } : { title: "Wikipedia" }) } },
  }),
});
const generateRoute = { ...META.generate,
  accepts: [{ scheme: "exact", price: GENERATE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: GENERATE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { schema: wrap("result", GenerateResult),
      example: { ok: true, result: { generate: "llms.txt", url: "https://www.wikipedia.org/",
        title: "Wikipedia", pagesUsed: 3, sitemapUrls: 0, sitemapPresent: true,
        robotsPresent: true, existingScore: 80, existingPresent: true,
        install: "Save llmsTxt as /llms.txt at site root (text/plain, UTF-8).",
        llmsTxt: "# Wikipedia\n\n> Example summary.\n\n## Key pages\n\n- [Home](https://www.wikipedia.org/): home\n",
        generatedScore: 100 } } } }),
};
const { extensions: _gb, ...generateProbe } = generateRoute;
const bundleRoute = { ...META.agentReady,
  accepts: [{ scheme: "exact", price: BUNDLE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: BUNDLE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { schema: wrap("result", AgentReadyResult),
      example: { ok: true, result: { check: "agent-ready", url: "https://www.wikipedia.org/",
        requestedUrl: "https://www.wikipedia.org/", redirectChain: [], redirectHops: 0,
        crossHostRedirect: false, score: 82, grade: "B",
        verdict: "agent-ready: AI crawlers/agents can read and trust this site",
        parts: exParts(), fixes: [], quickFixes: [],
        markdown: "# Agent readiness: https://www.wikipedia.org/\n\nScore 82/100 (grade B)." } } } }),
};
const { extensions: _bb, ...bundleProbe } = bundleRoute;
const prepayRoute = { ...META.prepay,
  accepts: [{ scheme: "exact", price: PREPAY_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: PREPAY_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" },
    inputSchema: UrlMethodInput,
    output: { schema: wrap("result", PrepayResult),
      example: { ok: true, result: { check: "prepay", url: "https://example.com/paid",
        priceUsd: 0.005, score: 88, verdict: "PAY — terms valid, payTo active on Base",
        reasons: ["payTo active: 120 txs"], terms: exX402.terms,
        payToWallet: { address: PAY_TO, chain: "Base (eip155:8453)", eth: 0.001, usdc: 3.5,
          txCount: 120, isContract: false },
        x402Checks: exX402.checks, warnings: [],
        note: "Unpaid probe only — no payment sent to target. Verdict is evidence, not a guarantee." } } } }),
};
const { extensions: _pb, ...prepayProbe } = prepayRoute;
const trustRoute = { ...META.trust,
  accepts: [{ scheme: "exact", price: TRUST_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: TRUST_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { schema: wrap("result", TrustResult),
      example: { ok: true, result: { check: "trust-verdict", url: "https://www.wikipedia.org/",
        requestedUrl: "https://www.wikipedia.org/", score: 82, riskScore: 18, grade: "B",
        verdict: "TRUST: no blocklist hit and strong signals; cite/pay with normal care",
        safetyVerdict: "NO_BLOCKLIST_HIT", payVerdict: "PAY_OK",
        phishing: { status: "not_listed", listed: [], checkedHosts: ["www.wikipedia.org"],
          source: "MetaMask eth-phishing-detect + Phishing.Database ACTIVE domains",
          sources: [
            { name: "MetaMask eth-phishing-detect",
              url: "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json",
              status: "not_listed", listed: [], entries: 198096, stale: false },
            { name: "Phishing.Database ACTIVE domains",
              url: "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
              status: "not_listed", listed: [], entries: 392757, stale: false }],
          entries: 590853, stale: false,
          meaning: "host not found in the checked blocklists — that is NOT proof the site is safe" },
        lookalike: { host: "www.wikipedia.org", unicodeHost: "www.wikipedia.org",
          isPunycode: false, registrableDomain: "wikipedia.org",
          status: "no_lookalike_found", brandMatch: null, official: false,
          brandCorpusSize: 196, confusables: [], findings: [],
          meaning: "no brand lookalike found — NOT proof of legitimacy" },
        tls: { status: "valid", host: "www.wikipedia.org", authorized: true,
          issuer: "Fixture CA", validTo: "2027-01-01T00:00:00.000Z", daysRemaining: 365,
          chainLength: 2, protocol: "TLSv1.3",
          meaning: "valid cert — NOT proof of legitimacy; revocation/CT not checked" },
        domainAge: { status: "known", domain: "wikipedia.org",
          registeredAt: "2001-01-13T00:00:00.000Z", ageDays: 9000,
          meaning: "age alone is NOT proof of legitimacy" },
        redirects: { hops: 0, chain: [], crossHost: false,
          requestedUrl: "https://www.wikipedia.org/", finalUrl: "https://www.wikipedia.org/" },
        reasons: ["security headers 82/100 (grade B)"], parts: exParts(), fixes: [],
        note: "Evidence only, not a guarantee. not_listed/unknown are not SAFE." } } } }),
};
const { extensions: _tb, ...trustProbe } = trustRoute;
const packageRoute = { ...META.packageSafety,
  accepts: [{ scheme: "exact", price: PACKAGE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: PACKAGE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { ecosystem: "npm", name: "express" },
    inputSchema: PackageInput,
    output: { schema: wrap("result", PackageResult),
      example: { ok: true, result: { check: "package-safety", ecosystem: "npm", name: "express",
        version: "5.0.0", latestVersion: "5.0.0", exists: true, score: 95,
        verdict: "INSTALL_OK", reasons: ["no known OSV advisories for 5.0.0"], flags: [],
        typosquat: null, vulns: [],
        facts: { deprecated: null, yanked: false, installScripts: [], sdistOnly: false,
          publishedAt: "2024-01-01T00:00:00Z", createdAt: "2010-01-01T00:00:00Z",
          weeklyDownloads: 1000000, maintainers: 5, license: "MIT",
          repository: "https://github.com/expressjs/express", osvOk: true },
        sources: ["https://registry.npmjs.org/express", "https://api.osv.dev/v1/query"],
        note: "Registry metadata + OSV advisories only; package code was not downloaded or executed. Evidence, not a safety guarantee." } } } }),
};
const { extensions: _pkb, ...packageProbe } = packageRoute;
const checkRoutes = {};
for (const [k, desc] of Object.entries(CHECKS)) {
  const route = checkRoute(desc, k);
  const { extensions: _b, ...probe } = route;
  checkRoutes[`POST /check/${k}`] = route;
  checkRoutes[`GET /check/${k}`] = probe;
  checkRoutes[`HEAD /check/${k}`] = probe;
}

// Probe compatibility (Market402): some directories read x402Version+accepts
// from the 402 BODY, not only the PAYMENT-REQUIRED header. Mirror the header
// challenge JSON into the body.
// EntangleIT verifier (31 Dec 2026) decodes the PAYMENT-REQUIRED header and
// requires v1 field names there: top-level payTo/amount/maxAmountRequired/
// network/asset/scheme plus accepts[0].maxAmountRequired (mirroring the v2
// amount). Add those mirrors to BOTH header and body; every v2 field
// (x402Version, resource, accepts[].amount/payTo/network/asset/scheme,
// extensions.bazaar) is preserved untouched — mirrors only, no rewrites.
app.use((_req, res, next) => {
  const origJson = res.json.bind(res);
  res.json = (body) => {
    if (res.statusCode === 402) {
      const hdr = res.getHeader("payment-required");
      if (typeof hdr === "string" && hdr) {
        try {
          const terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
          if (terms && Array.isArray(terms.accepts) && terms.accepts.length) {
            const accepts = terms.accepts.map((a) =>
              a && a.amount != null && a.maxAmountRequired == null
                ? { ...a, maxAmountRequired: a.amount }
                : a);
            const first = accepts[0] || {};
            const mirror = {};
            for (const k of ["payTo", "amount", "maxAmountRequired", "network", "asset", "scheme"])
              if (first[k] != null) mirror[k] = first[k];
            const mirrored = { ...terms, ...mirror, accepts };
            res.setHeader("payment-required",
              Buffer.from(JSON.stringify(mirrored), "utf8").toString("base64"));
            return origJson({ error: "Payment required", ...mirrored });
          }
        } catch { /* fall through to original body/header */ }
      }
    }
    return origJson(body);
  };
  next();
});

// Validation BEFORE payment (hybrid, probe-compatible):
// - GET/HEAD paid paths pass through untouched (402 discovery probes).
// - POST with a payment header: full syntactic validation -> structured
//   400 before verify/settle, so the buyer keeps an unused authorization
//   and can retry corrected. (Settlement only ever happens after a 200;
//   this avoids a wasted signature + facilitator verify call.)
// - POST without a payment header: only present-but-invalid fields are
//   rejected 400; missing/empty body still returns 402 terms so
//   directories probing paid routes keep seeing the challenge.
// No DNS here (free DNS oracle / TOCTOU): syntactic + literal-IP only.
// Full assertPublicUrl (DNS + SSRF) stays in the handlers as defence in
// depth; its 422 also never settles. Unknown body fields are ignored.
const PAID_POSTS = new Set(["/audit", "/check/meta", "/check/llms", "/check/robots",
  "/check/headers", "/check/x402", "/check/agent-ready", "/check/trust-verdict",
  "/check/prepay", "/check/package-safety", "/generate/llms"]);
const METHOD_ROUTES = new Set(["/check/x402", "/check/prepay"]);
function syntacticUrlError(raw) {
  if (raw.length > 2048) return "url too long (max 2048 chars)";
  let u; try { u = new URL(raw); } catch { return "url must be a valid http/https URL"; }
  if (!["http:", "https:"].includes(u.protocol)) return "only http/https URLs";
  if (u.username || u.password) return "URLs with embedded credentials are not auditable";
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal"))
    return "local/internal hosts are not auditable";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) {
    if (isPrivateIp(host)) return "private IP URLs are not auditable";
  }
  return null;
}
app.use((req, res, next) => {
  if (req.method !== "POST" || !PAID_POSTS.has(req.path)) return next();
  const hasPayment = Boolean(req.get("payment-signature") || req.get("x-payment"));
  const body = (req.body && typeof req.body === "object" && !Array.isArray(req.body)) ? req.body : {};
  const fail = (msg) => res.status(400).json(errorBody(req, "invalid_input", msg, false,
    req.path === "/check/package-safety"
      ? 'body must be {"ecosystem":"npm|pypi","name":"express","version":"optional"}'
      : 'body must be {"url":"https://..."}'));
  if (req.path === "/check/package-safety") {
    const name = body.name ?? body.package;
    if (name == null || name === "") return hasPayment ? fail("name is required") : next();
    if (typeof name !== "string") return fail("name must be a string");
    if (body.version != null && typeof body.version !== "string")
      return fail("version must be a string");
    // Pure check (no network): same ecosystem/name/version rules as handler
    try { normalizePackageInput(body); } catch (e) { return fail(String(e.message || e)); }
    return next();
  }
  if (body.url == null || body.url === "") return hasPayment ? fail("url is required") : next();
  if (typeof body.url !== "string") return fail("url must be a string");
  const urlErr = syntacticUrlError(body.url);
  if (urlErr) return fail(urlErr);
  if (METHOD_ROUTES.has(req.path) && body.method != null &&
      !["GET", "POST"].includes(String(body.method).toUpperCase()))
    return fail("method must be GET or POST");
  return next();
});

const facilitatorClient = new HTTPFacilitatorClient({ url: cfg.facilitator });
app.use(paymentMiddleware(
  {
    "POST /audit": auditRoute,
    "GET /audit": probeRoute,
    "HEAD /audit": probeRoute,
    ...checkRoutes,
    "POST /check/agent-ready": bundleRoute,
    "GET /check/agent-ready": bundleProbe,
    "HEAD /check/agent-ready": bundleProbe,
    "POST /check/prepay": prepayRoute,
    "GET /check/prepay": prepayProbe,
    "HEAD /check/prepay": prepayProbe,
    "POST /check/trust-verdict": trustRoute,
    "GET /check/trust-verdict": trustProbe,
    "HEAD /check/trust-verdict": trustProbe,
    "POST /check/package-safety": packageRoute,
    "GET /check/package-safety": packageProbe,
    "HEAD /check/package-safety": packageProbe,
    "POST /generate/llms": generateRoute,
    "GET /generate/llms": generateProbe,
    "HEAD /generate/llms": generateProbe,
  },
  new x402ResourceServer(facilitatorClient)
    .register(cfg.network, new ExactEvmScheme())
    .registerExtension(bazaarResourceServerExtension),
));

app.post("/audit", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json(errorBody(req, "invalid_input", "url is required", false, 'body must be {"url":"https://..."}'));
  try {
    res.json({ ok: true, audit: await auditUrl(url) });
  } catch (e) {
    sendError(req, res, e);
  }
});
// Paid GET/HEAD probes only need the 402 challenge above; the audit itself is POST.
app.get("/audit", (req, res) => methodNotAllowed(req, res, "/audit", '{"url":"https://..."}'));

for (const k of Object.keys(CHECKS)) {
  app.post(`/check/${k}`, async (req, res) => {
    const url = req.body?.url;
    if (typeof url !== "string" || !url) return res.status(400).json(errorBody(req, "invalid_input", "url is required", false, 'body must be {"url":"https://..."}'));
    try {
      res.json({ ok: true, result: await checkUrl(k, url, { method: req.body?.method }) });
    } catch (e) {
      sendError(req, res, e);
    }
  });
  app.get(`/check/${k}`, (req, res) => methodNotAllowed(req, res, `/check/${k}`, '{"url":"https://..."}'));
}

app.listen(PORT, () => console.log(`gabbar-x402-audit [${MODE}] http://localhost:${PORT} payTo=${PAY_TO} price=${PRICE}`));
// Warm both phishing blocklists at boot + refresh every 5h (cache TTL
// 6h) so a buyer never waits on the ~11MB second-list download.
// Failures are non-fatal: trust verdicts report UNKNOWN + CAUTION cap.
const warmBlocklists = () => { loadBlocklists().catch(() => {}); };
warmBlocklists();
setInterval(warmBlocklists, 5 * 60 * 60 * 1000).unref();

app.post("/generate/llms", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json(errorBody(req, "invalid_input", "url is required", false, 'body must be {"url":"https://..."}'));
  try { res.json({ ok: true, result: await generateLlms(url) }); }
  catch (e) { sendError(req, res, e); }
});
app.get("/generate/llms", (req, res) => methodNotAllowed(req, res, "/generate/llms", '{"url":"https://..."}'));

app.post("/check/agent-ready", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json(errorBody(req, "invalid_input", "url is required", false, 'body must be {"url":"https://..."}'));
  try { res.json({ ok: true, result: await agentReadyUrl(url) }); }
  catch (e) { sendError(req, res, e); }
});
app.get("/check/agent-ready", (req, res) => methodNotAllowed(req, res, "/check/agent-ready", '{"url":"https://..."}'));

app.post("/check/prepay", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json(errorBody(req, "invalid_input", "url is required", false, 'body must be {"url":"https://..."}'));
  try { res.json({ ok: true, result: await prepayUrl(url, req.body?.method) }); }
  catch (e) { sendError(req, res, e); }
});
app.get("/check/prepay", (req, res) => methodNotAllowed(req, res, "/check/prepay", '{"url":"https://..."}'));
app.post("/check/trust-verdict", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json(errorBody(req, "invalid_input", "url is required", false, 'body must be {"url":"https://..."}'));
  try { res.json({ ok: true, result: await trustVerdictUrl(url) }); }
  catch (e) { sendError(req, res, e); }
});
app.get("/check/trust-verdict", (req, res) => methodNotAllowed(req, res, "/check/trust-verdict", '{"url":"https://..."}'));

app.post("/check/package-safety", async (req, res) => {
  if (!req.body?.name && !req.body?.package)
    return res.status(400).json(errorBody(req, "invalid_input", "name is required", false, 'body must be {"ecosystem":"npm|pypi","name":"express","version":"optional"}'));
  try { res.json({ ok: true, result: await checkPackageSafety(req.body) }); }
  catch (e) { sendError(req, res, e); }
});
app.get("/check/package-safety", (req, res) => methodNotAllowed(req, res, "/check/package-safety", '{"ecosystem":"npm","name":"express"}'));

// Unknown routes: JSON 404 with free discovery pointers (never HTML).
app.use((req, res) => res.status(404).json({ ...errorBody(req, "not_found", `no route ${req.method} ${req.path}`, false), free_routes: FREE_ROUTES, sample: "/sample", pricing: "/pricing" }));
