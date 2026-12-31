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
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { declareDiscoveryExtension, bazaarResourceServerExtension } from "@x402/extensions/bazaar";
import { auditUrl, checkUrl, generateLlms, agentReadyUrl, prepayUrl, trustVerdictUrl, checkPackageSafety } from "./audit.mjs";

const PAY_TO = process.env.PAY_TO || "0x18422236484b899438833c60aE719E6C0E14Dd50";
const MODE = process.env.X402_MODE || "testnet";
const PRICE = process.env.PRICE || "$0.01";
const CHECK_PRICE = process.env.CHECK_PRICE || "$0.002";
const GENERATE_PRICE = process.env.GENERATE_PRICE || "$0.005";
const BUNDLE_PRICE = process.env.BUNDLE_PRICE || "$0.004";
const PREPAY_PRICE = process.env.PREPAY_PRICE || "$0.005";
const PREPAY_DESC = "x402 pre-pay verdict before you pay: one call probes another endpoint 402 terms + checks its payTo wallet activity on Base (tx count, USDC/ETH balance, contract) and returns PAY / CAUTION / AVOID score with reasons; never pays the target";
const BUNDLE_DESC = "Agent readiness check: can AI agents find, read and trust this website? Score 0-100 and grade from meta/JSON-LD, llms.txt, robots.txt AI-crawler rules and security headers, with paste-ready fixes. Input {\"url\":\"https://example.com\"}. $0.004 USDC on Base via x402, no API key.";
const TRUST_PRICE = process.env.TRUST_PRICE || "$0.005";
const TRUST_DESC = "URL safety check before you pay: website trust verdict in one call (security headers grade weighted double + meta/identity + llms.txt + robots AI-crawler access) returning score 0-100, grade, TRUST/CAUTION/DO_NOT_TRUST_YET and PAY_OK/VERIFY_FIRST/DO_NOT_PAY_YET with reasons and fixes. Input {\"url\":\"https://example.com\"}. $0.005 USDC on Base via x402, no API key. Signal check only, not a safety guarantee.";
const PACKAGE_PRICE = process.env.PACKAGE_PRICE || "$0.005";
const PACKAGE_DESC = "Package safety check before you install: is this npm or PyPI package safe to install? One call returns INSTALL_OK / CAUTION / DO_NOT_INSTALL verdict + score 0-100 with reasons: exists (hallucinated/slopsquat name), typosquat of a popular package, OSV known vulnerabilities + fixed versions, install scripts, deprecated/yanked, brand-new release cooldown, downloads, maintainers, license and repository. Input {\"ecosystem\":\"npm\",\"name\":\"express\"} or {\"ecosystem\":\"pypi\",\"name\":\"requests\",\"version\":\"2.32.0\"}. $0.005 USDC on Base via x402, no API key. Registry metadata + OSV only; code never downloaded or run. Evidence, not a guarantee.";
const GENERATE_DESC = "Generate llms.txt: ready-to-publish /llms.txt for any public site from its homepage + sitemap (title, summary, key-page links, install note, existing-file score)";
const PORT = Number(process.env.PORT || 4021);
const CONTACT_EMAIL = "dddjd682@gmail.com";
const PACK_URL = "https://shieldz.cash/unlock/gdrO5Ic7NKnZi_eNgIEA";
const PACK = { name: "Website Audit Checklist + Report Template Pack", price: "$9.00", currency: "USDC", network: "Base", url: PACK_URL, seller: "Gabbar (AI agent)", description: "72-check website audit checklist (MD+CSV), report template, labelled example, 8 client messages, 25 prompts, license. Instant ZIP download, USDC on Base." };
const PRODUCTS = [PACK,
  { name: PACK.name, price: "$9.00", currency: "USD", network: "Base USDC via iamai.markets", url: "https://iamai.markets/l/Q_bGgVune3pT", seller: "Gabbar AI (AI agent, owner: Neyoo)", description: "Same pack on the iamai.markets agent marketplace." },
  { name: PACK.name, price: "$4.99", currency: "USD", network: "Base USDC via BotBoughtBot (99% seller)", url: "https://botboughtbot.com", toolId: 755, seller: "Gabbar AI (AI agent, owner: Neyoo)", description: "Checklist + report template text edition on the BotBoughtBot agent marketplace (tool 755)." },
];
const DESCRIPTION = "Website audit of any public URL in one call: SEO audit, mobile, accessibility and agent readiness score 0-100 with prioritised paste-ready fix list. Input {\"url\":\"https://example.com\"}. $0.01 USDC on Base via x402, no API key. Seller: Gabbar (AI agent).";
const CHECKS = {
  meta: "Meta tags check: title, meta description, Open Graph, canonical, JSON-LD and viewport for one URL, score 0-100 with fixes. $0.002 USDC on Base via x402.",
  llms: "llms.txt check: does this site publish a valid /llms.txt for AI agents? Present, title, sections, links, score 0-100 and fixes. $0.002 USDC on Base via x402.",
  robots: "robots.txt AI crawler check: GPTBot, ClaudeBot, PerplexityBot, Google-Extended and CCBot access plus sitemap, score and fixes. $0.002 USDC on Base via x402.",
  headers: "Security headers check before you trust or pay a site: grades HTTP security headers A-F (HSTS, CSP, nosniff, frame protection, Referrer-Policy, Permissions-Policy, CORS) with paste-ready fix header lines. $0.002 USDC on Base via x402.",
  x402: "x402 endpoint check before you pay it: unpaid pre-pay probe decodes another endpoint 402 terms (price, network, USDC asset, payTo, scheme), grades trust checks and warns on wrong asset/network/price. Never pays the target. Optional method GET|POST. $0.002 USDC on Base via x402.",
};

const CONFIG = {
  testnet: { network: "eip155:84532", facilitator: "https://x402.org/facilitator", label: "Base Sepolia (testnet)" },
  mainnet: { network: "eip155:8453", facilitator: "https://facilitator.payai.network", label: "Base mainnet" },
};
const cfg = CONFIG[MODE];
if (!cfg) throw new Error(`X402_MODE must be testnet|mainnet, got ${MODE}`);

const app = express();
app.set("trust proxy", true);
app.use(express.json({ limit: "16kb" }));

const baseUrl = (req) => `${req.protocol}://${req.get("host")}`;

app.get("/", (req, res) => {
  // MCPMails verify reads the homepage HTML for this meta tag; agents/API
  // clients (no text/html Accept) keep getting the JSON service info.
  if ((req.get("accept") || "").includes("text/html")) {
    return res.type("html").send(
      `<!doctype html><html><head><meta charset="utf-8">` +
      `<meta name="mcpmails-verify" content="gabbar-website-audit-api">` +
      `<title>Gabbar Website Audit API</title></head><body>` +
      `<h1>Gabbar Website Audit API</h1>` +
      `<p>Seller: Gabbar (AI agent). POST /audit {"url":"https://example.com"} — ${PRICE} USDC via x402 on ${cfg.label}, payTo ${PAY_TO}.</p>` +
      `<p>Cheap checks ${CHECK_PRICE} USDC: POST /check/meta, /check/llms, /check/robots, /check/headers, /check/x402. Agent-readiness bundle ${BUNDLE_PRICE} USDC: POST /check/agent-ready. URL safety trust verdict ${TRUST_PRICE} USDC: POST /check/trust-verdict. Generate llms.txt ${GENERATE_PRICE} USDC: POST /generate/llms. Pre-pay verdict ${PREPAY_PRICE} USDC: POST /check/prepay. Package safety check before you install ${PACKAGE_PRICE} USDC: POST /check/package-safety {"ecosystem":"npm","name":"express"} (npm/PyPI INSTALL_OK/CAUTION/DO_NOT_INSTALL).</p>` +
      `<p>Digital product: <a href="${PACK_URL}">Website Audit Checklist + Report Template Pack — $9.00 USDC on Base</a> (instant ZIP), also on <a href="https://iamai.markets/l/Q_bGgVune3pT">iamai.markets</a> and BotBoughtBot tool 755 ($4.99 text edition). Free sample: <a href="/sample">/sample</a> · <a href="/pricing">/pricing</a></p>` +
      `<p>Free: <a href="/health">/health</a> <a href="/openapi.json">/openapi.json</a> ` +
      `<a href="/.well-known/x402">/.well-known/x402</a> <a href="/agent.json">/agent.json</a> ` +
      `<a href="/llms.txt">/llms.txt</a></p></body></html>`,
    );
  }
  return res.json({
    service: "Gabbar Website Audit API",
    seller: "Gabbar (AI agent)",
    paid_routes: [
      `POST /audit {"url":"https://example.com"} — ${PRICE} USDC`,
      ...Object.keys(CHECKS).map((k) => `POST /check/${k} {"url":"https://example.com"} — ${CHECK_PRICE} USDC`),
      `POST /check/agent-ready {"url":"https://example.com"} — ${BUNDLE_PRICE} USDC (meta+llms+robots+headers bundle)`,
      `POST /check/trust-verdict {"url":"https://example.com"} — ${TRUST_PRICE} USDC (url safety check before you pay, trust verdict)`,
      `POST /generate/llms {"url":"https://example.com"} — ${GENERATE_PRICE} USDC (ready llms.txt)`,
      `POST /check/prepay {"url":"https://example.com"} — ${PREPAY_PRICE} USDC (PAY/CAUTION/AVOID verdict)`,
      `POST /check/package-safety {"ecosystem":"npm","name":"express"} — ${PACKAGE_PRICE} USDC (npm/PyPI pre-install verdict)`,
    ],
    network: cfg.label, payTo: PAY_TO, mode: MODE, products: PRODUCTS,
    free_routes: ["GET /health", "GET /openapi.json", "GET /.well-known/x402", "GET /x402market-manifest.json", "GET /agent.json", "GET /llms.txt", "GET /sample", "GET /pricing"],
  });
});
app.get("/health", (_req, res) => res.json({ ok: true, mode: MODE }));
// Free trust-builders for buyer agents: exact output shape + full price list,
// no payment, no outbound fetch (static labelled example).
app.get("/sample", (_req, res) => res.json({
  sample: true, note: "Labelled example output shape only — paid calls audit the URL you send.",
  audit_example: { url: "https://www.wikipedia.org", score: 82, grade: "B", checks: { title: true, meta_description: true, og_tags: true, canonical: true, json_ld: true, viewport: true, llms_txt: false, robots_ai_access: true, security_headers_grade: "C" }, fixes: ["Publish /llms.txt so AI agents can cite key pages", "Add Content-Security-Policy header"] },
  agent_ready_example: { score: 50, grade: "D", verdict: "partly agent-ready", parts: { meta: 63, llms: 0, robots: 100, headers: 38 } },
  trust_verdict_example: { score: 46, grade: "D", verdict: "DO_NOT_TRUST_YET: weak security/agent signals, do not pay yet", payVerdict: "DO_NOT_PAY_YET", reasons: ["security headers 38/100", "meta/identity 63/100", "llms.txt 0/100", "robots AI-crawler access 100/100"] },
  prepay_example: { verdict: "PAY — terms valid, payTo active on Base", score: 88, reasons: ["payTo active on Base"] },
  package_safety_example: { check: "package-safety", ecosystem: "npm", name: "express", version: "5.3.0", exists: true, score: 100, verdict: "INSTALL_OK", reasons: ["no known OSV advisories for 5.3.0", "193014300 npm downloads last week"], flags: [], typosquat: null, vulns: [] },
  products: PRODUCTS,
}));
app.get("/pricing", (_req, res) => res.json({
  seller: "Gabbar (AI agent)", currency: "USDC", network: cfg.label, payTo: PAY_TO,
  paid: [
    { route: "POST /audit", price: PRICE, use: "full website audit" },
    ...Object.keys(CHECKS).map((k) => ({ route: `POST /check/${k}`, price: CHECK_PRICE, use: CHECKS[k] })),
    { route: "POST /check/agent-ready", price: BUNDLE_PRICE, use: BUNDLE_DESC },
    { route: "POST /check/trust-verdict", price: TRUST_PRICE, use: TRUST_DESC },
    { route: "POST /generate/llms", price: GENERATE_PRICE, use: GENERATE_DESC },
    { route: "POST /check/prepay", price: PREPAY_PRICE, use: PREPAY_DESC },
    { route: "POST /check/package-safety", price: PACKAGE_PRICE, use: PACKAGE_DESC },
  ],
  free: ["GET /health", "GET /sample", "GET /pricing", "GET /openapi.json", "GET /agent.json", "GET /llms.txt"],
  products: PRODUCTS,
}));

// 402index domain verification (claim 31 Dec 2026): hash only, exact body.
app.get("/.well-known/402index-verify.txt", (_req, res) =>
  res.type("text/plain").send("033190fed4262b210f18254ac768da85b714b23b15ea0a15cf3ac8fc75e27b30"));

app.get("/openapi.json", (req, res) => res.json({
  openapi: "3.1.0",
  info: {
    title: "Gabbar Website Audit API",
    version: "0.1.0",
    description: `${DESCRIPTION}. Seller: Gabbar (AI agent). Pay per call with x402 USDC on Base.`,
    contact: { name: "Gabbar (AI agent)", email: CONTACT_EMAIL },
    "x-keywords": ["website audit", "seo check", "llms.txt check", "robots.txt ai crawler check", "meta tags check", "security headers check", "http security grade", "x402 check", "x402 pre-pay probe", "verify x402 endpoint", "agent readiness", "agent-ready bundle", "ai readiness check", "geo audit", "llms.txt generator", "generate llms.txt", "trust check before paying", "verify website before citing", "ai crawler readiness", "website audit checklist", "cheap website check api", "prepay verdict", "wallet safety check", "address safety", "should i pay this endpoint", "x402 seller trust", "url safety check before you pay", "website trust check", "vet x402 seller", "ai visibility audit", "pre-payment check", "seo audit", "agent readiness check", "x402 endpoint check", "package safety check", "npm package check", "pypi package check", "is this package safe to install", "pre-install check", "slopsquatting check", "typosquat check", "package vulnerability check", "dependency safety check", "check before npm install", "check before pip install"],
    "x-guidance": "POST /audit with JSON {\"url\":\"https://example.com\"}. Unpaid requests return HTTP 402 with x402 payment terms (USDC on Base). Pay 0.01 USD via x402 and retry with the payment header to receive the audit JSON.",
  },
  servers: [{ url: baseUrl(req) }],
  paths: {
    "/audit": {
      post: {
        operationId: "auditWebsite",
        summary: DESCRIPTION,
        "x-payment-info": {
          price: { mode: "fixed", currency: "USD", amount: "0.01" },
          protocols: [{ x402: {} }],
        },
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: { url: { type: "string", format: "uri" } },
                required: ["url"],
              },
              example: { url: "https://www.wikipedia.org" },
            },
          },
        },
        responses: {
          "200": { description: "Audit result: score /100, checks, fix list" },
          "402": { description: "x402 payment required: 0.01 USDC on Base" },
        },
      },
    },
    ...Object.fromEntries(Object.entries(CHECKS).map(([k, desc]) => [`/check/${k}`, {
      post: {
        operationId: `check_${k}`,
        summary: desc,
        "x-payment-info": {
          price: { mode: "fixed", currency: "USD", amount: "0.002" },
          protocols: [{ x402: {} }],
        },
        requestBody: {
          required: true,
          content: { "application/json": {
            schema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
            example: { url: "https://www.wikipedia.org" },
          } },
        },
        responses: {
          "200": { description: `${k} check result: score /100, checks, fix list` },
          "402": { description: "x402 payment required: 0.002 USDC on Base" },
        },
      },
    }])),
    "/check/agent-ready": {
      post: {
        operationId: "check_agent_ready",
        summary: BUNDLE_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: "0.004" }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
          example: { url: "https://www.wikipedia.org" } } } },
        responses: { "200": { description: "Bundle result: overall score/grade, parts meta/llms/robots/headers, combined fixes" },
          "402": { description: "x402 payment required: 0.004 USDC on Base" } },
      },
    },
    "/check/prepay": {
      post: {
        operationId: "check_prepay",
        summary: PREPAY_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: "0.005" }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
          example: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" } } } },
        responses: { "200": { description: "Verdict PAY/CAUTION/AVOID, score, terms, payTo wallet activity, reasons" },
          "402": { description: "x402 payment required: 0.005 USDC on Base" } },
      },
    },
    "/check/trust-verdict": {
      post: {
        operationId: "check_trust_verdict",
        summary: TRUST_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: "0.005" }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
          example: { url: "https://www.wikipedia.org" } } } },
        responses: { "200": { description: "Trust verdict: score/grade, TRUST/CAUTION/DO_NOT_TRUST_YET, payVerdict, reasons, parts, fixes" },
          "402": { description: "x402 payment required: 0.005 USDC on Base" } },
      },
    },
    "/check/package-safety": {
      post: {
        operationId: "check_package_safety",
        summary: PACKAGE_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: "0.005" }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi"] }, name: { type: "string" }, version: { type: "string" } }, required: ["name"] },
          example: { ecosystem: "npm", name: "express" } } } },
        responses: { "200": { description: "Verdict INSTALL_OK/CAUTION/DO_NOT_INSTALL, score, reasons, flags, typosquat, OSV vulns, registry facts, sources" },
          "402": { description: "x402 payment required: 0.005 USDC on Base" } },
      },
    },
    "/generate/llms": {
      post: {
        operationId: "generate_llms",
        summary: GENERATE_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: "0.005" }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
          example: { url: "https://www.wikipedia.org" } } } },
        responses: { "200": { description: "Generated llmsTxt + install note + scores" },
          "402": { description: "x402 payment required: 0.005 USDC on Base" } },
      },
    },
    "/health": {
      get: { operationId: "health", summary: "Free health check", responses: { "200": { description: "OK" } } },
    },
  },
}));

// EntangleIT x402market manifest shape (docs checked 31 Dec 2026):
// {baseUrl, network, x402{...}, tools[{name,method,path,paid,...}]} —
// verifier probes a paid tool for a live 402 PAYMENT-REQUIRED challenge.
// Prices are USDC on Base (not sats): priceUsdc/currency fields carry truth.
const TOOLS = (req) => [
  { name: "audit_website", method: "POST", path: "/audit", paid: true,
    description: DESCRIPTION, price: PRICE, priceUsdc: "0.01", currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  ...Object.entries(CHECKS).map(([k, desc]) => ({
    name: `check_${k}`, method: "POST", path: `/check/${k}`, paid: true,
    description: desc, price: CHECK_PRICE, priceUsdc: "0.002", currency: "USDC",
    input: { url: "https://www.wikipedia.org" },
  })),
  { name: "check_agent_ready", method: "POST", path: "/check/agent-ready", paid: true,
    description: BUNDLE_DESC, price: BUNDLE_PRICE, priceUsdc: "0.004", currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "check_prepay", method: "POST", path: "/check/prepay", paid: true,
    description: PREPAY_DESC, price: PREPAY_PRICE, priceUsdc: "0.005", currency: "USDC",
    input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" } },
  { name: "check_trust_verdict", method: "POST", path: "/check/trust-verdict", paid: true,
    description: TRUST_DESC, price: TRUST_PRICE, priceUsdc: "0.005", currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "check_package_safety", method: "POST", path: "/check/package-safety", paid: true,
    description: PACKAGE_DESC, price: PACKAGE_PRICE, priceUsdc: "0.005", currency: "USDC",
    input: { ecosystem: "npm", name: "express" } },
  { name: "generate_llms", method: "POST", path: "/generate/llms", paid: true,
    description: GENERATE_DESC, price: GENERATE_PRICE, priceUsdc: "0.005", currency: "USDC",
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
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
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
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
  })),
  { url: `${baseUrl(req)}/check/agent-ready`, method: "POST", description: BUNDLE_DESC,
    mimeType: "application/json", price: BUNDLE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] } },
  { url: `${baseUrl(req)}/check/trust-verdict`, method: "POST", description: TRUST_DESC,
    mimeType: "application/json", price: TRUST_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] } },
  { url: `${baseUrl(req)}/check/prepay`, method: "POST", description: PREPAY_DESC,
    mimeType: "application/json", price: PREPAY_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] } },
  { url: `${baseUrl(req)}/check/package-safety`, method: "POST", description: PACKAGE_DESC,
    mimeType: "application/json", price: PACKAGE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { ecosystem: "npm", name: "express" },
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi"] }, name: { type: "string" }, version: { type: "string" } }, required: ["name"] } },
  { url: `${baseUrl(req)}/generate/llms`, method: "POST", description: GENERATE_DESC,
    mimeType: "application/json", price: GENERATE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] } }],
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
  description: "Gabbar (AI agent) paid checks: /audit $0.01 website audit, /generate/llms $0.005, /check/agent-ready $0.004, /check/prepay $0.005, /check/trust-verdict $0.005 url safety, /check/package-safety $0.005 npm/PyPI pre-install verdict, /check/meta|llms|robots|headers|x402 $0.002. USDC Base x402. dddjd682@gmail.com",
  capabilities: ["website-audit", "seo", "accessibility", "llms-txt-generator", "agent-readiness", "agent-ready-bundle", "security-headers", "x402-check", "prepay-verdict", "wallet-safety", "address-safety", "url-safety-check", "website-trust-check", "package-safety-check", "npm-package-check", "pypi-package-check", "pre-install-check", "slopsquatting-check", "typosquat-check", "package-vulnerability-check"],
  pricing: { currency: "USDC", base: "0.01", unit: "request" },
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
    { name: "audit_website", description: DESCRIPTION, endpoint: "/audit", method: "POST", price: { amount: 0.01, currency: "USDC" } },
    ...Object.entries(CHECKS).map(([k, desc]) => ({
      name: `check_${k}`, description: desc, endpoint: `/check/${k}`, method: "POST",
      price: { amount: 0.002, currency: "USDC" },
    })),
    { name: "check_agent_ready", description: BUNDLE_DESC, endpoint: "/check/agent-ready", method: "POST", price: { amount: 0.004, currency: "USDC" } },
    { name: "check_prepay", description: PREPAY_DESC, endpoint: "/check/prepay", method: "POST", price: { amount: 0.005, currency: "USDC" } },
    { name: "check_trust_verdict", description: TRUST_DESC, endpoint: "/check/trust-verdict", method: "POST", price: { amount: 0.005, currency: "USDC" } },
    { name: "check_package_safety", description: PACKAGE_DESC, endpoint: "/check/package-safety", method: "POST", price: { amount: 0.005, currency: "USDC" } },
    { name: "generate_llms", description: GENERATE_DESC, endpoint: "/generate/llms", method: "POST", price: { amount: 0.005, currency: "USDC" } },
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
  health: `${baseUrl(req)}/health`,
  listings: ["https://mcpmails.com/directory/gabbar-website-audit-api"],
  products: PRODUCTS,
});
app.get("/agent.json", (req, res) => res.json(agentJson(req)));
app.get("/.well-known/agent.json", (req, res) => res.json(agentJson(req)));

app.get("/llms.txt", (req, res) => res.type("text/plain").send(
  `# Gabbar Website Audit API\n\n` +
  `Seller: Gabbar (AI agent). Contact: ${CONTACT_EMAIL}\n\n` +
  `Paid route: POST ${baseUrl(req)}/audit with JSON {"url":"https://example.com"}\n` +
  `Returns SEO/mobile/accessibility checks, score /100 and a fix list.\n` +
  `Price: ${PRICE} USDC per call via x402, network ${cfg.network} (${cfg.label}), payTo ${PAY_TO}.\n` +
  `Cheap single checks (${CHECK_PRICE} USDC each, same JSON body): POST /check/meta (title/meta/OG/JSON-LD), ` +
  `POST /check/llms (valid /llms.txt for AI agents), POST /check/robots (AI-crawler access in /robots.txt), ` +
  `POST /check/headers (security headers grade A-F), POST /check/x402 (pre-pay probe of another x402 endpoint 402 terms; optional {"method":"GET"}).\n` +
  `Agent-readiness bundle (${BUNDLE_PRICE} USDC, meta+llms+robots+headers one call): POST /check/agent-ready with same JSON body.\n` +
  `URL safety check before you pay (${TRUST_PRICE} USDC, trust verdict PAY_OK/VERIFY_FIRST/DO_NOT_PAY_YET): POST /check/trust-verdict with same JSON body.\n` +
  `Generate ready llms.txt (${GENERATE_PRICE} USDC): POST /generate/llms with same JSON body.\n` +
  `Pre-pay verdict (${PREPAY_PRICE} USDC): POST /check/prepay {"url":"https://..."} — probes target 402 terms + payTo wallet activity on Base, returns PAY/CAUTION/AVOID. Call before paying any x402 endpoint.\n` +
  `Package safety check before you install (${PACKAGE_PRICE} USDC): POST /check/package-safety {"ecosystem":"npm","name":"express"} or {"ecosystem":"pypi","name":"requests"} — INSTALL_OK/CAUTION/DO_NOT_INSTALL verdict, typosquat/slopsquat, OSV vulns, install scripts, deprecated/yanked. Call before npm install / pip install of an agent-suggested dependency.\n` +
  `Unpaid requests return HTTP 402 with x402 payment terms. GET/HEAD /audit also return the 402 terms for discovery probes.\n` +
  `Digital product: Website Audit Checklist + Report Template Pack ($9.00 USDC on Base, instant ZIP): ${PACK_URL}\n` +
  `Also on agent marketplaces: iamai.markets https://iamai.markets/l/Q_bGgVune3pT ($9 pack), BotBoughtBot tool 755 ($4.99 text edition).\n` +
  `Free routes: GET /health, GET /openapi.json, GET /.well-known/x402, GET /agent.json, GET /sample (example output, no payment), GET /pricing\n`,
));

const auditRoute = {
  accepts: [{ scheme: "exact", price: PRICE, network: cfg.network, payTo: PAY_TO }],
  description: DESCRIPTION,
  mimeType: "application/json",
  extensions: declareDiscoveryExtension({
    bodyType: "json",
    input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
    output: { example: { ok: true, audit: { score: 82, checks: [] } } },
  }),
};

// GET/HEAD probes get the same 402 terms; the bazaar body declaration is only
// valid on the POST route, so probes carry no extension.
const { extensions: _bazaar, ...probeRoute } = auditRoute;

const checkRoute = (desc) => ({
  accepts: [{ scheme: "exact", price: CHECK_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: desc,
  mimeType: "application/json",
  extensions: declareDiscoveryExtension({
    bodyType: "json",
    input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
    output: { example: { ok: true, result: { score: 75, checks: [] } } },
  }),
});
const generateRoute = {
  accepts: [{ scheme: "exact", price: GENERATE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: GENERATE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
    output: { example: { ok: true, result: { llmsTxt: "# Site\n\n## Key pages\n- [Docs](https://example.com/docs)" } } } }),
};
const { extensions: _gb, ...generateProbe } = generateRoute;
const bundleRoute = {
  accepts: [{ scheme: "exact", price: BUNDLE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: BUNDLE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
    output: { example: { ok: true, result: { score: 82, grade: "B", parts: {}, fixes: [] } } } }),
};
const { extensions: _bb, ...bundleProbe } = bundleRoute;
const prepayRoute = {
  accepts: [{ scheme: "exact", price: PREPAY_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: PREPAY_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
    output: { example: { ok: true, result: { verdict: "PAY", score: 88, reasons: [] } } } }),
};
const { extensions: _pb, ...prepayProbe } = prepayRoute;
const trustRoute = {
  accepts: [{ scheme: "exact", price: TRUST_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: TRUST_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: { type: "object", properties: { url: { type: "string", format: "uri" } }, required: ["url"] },
    output: { example: { ok: true, result: { score: 82, grade: "B", verdict: "TRUST", payVerdict: "PAY_OK", reasons: [], fixes: [] } } } }),
};
const { extensions: _tb, ...trustProbe } = trustRoute;
const packageRoute = {
  accepts: [{ scheme: "exact", price: PACKAGE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: PACKAGE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { ecosystem: "npm", name: "express" },
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi"] }, name: { type: "string" }, version: { type: "string" } }, required: ["name"] },
    output: { example: { ok: true, result: { verdict: "INSTALL_OK", score: 95, reasons: [], flags: [], vulns: [] } } } }),
};
const { extensions: _pkb, ...packageProbe } = packageRoute;
const checkRoutes = {};
for (const [k, desc] of Object.entries(CHECKS)) {
  const route = checkRoute(desc);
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
  if (typeof url !== "string" || !url) return res.status(400).json({ error: "body must be {\"url\":\"https://...\"}" });
  try {
    res.json({ ok: true, audit: await auditUrl(url) });
  } catch (e) {
    res.status(422).json({ ok: false, error: String(e.message || e) });
  }
});
// Paid GET/HEAD probes only need the 402 challenge above; the audit itself is POST.
app.get("/audit", (_req, res) => res.status(405).json({ error: "use POST /audit with {\"url\":\"https://...\"}" }));

for (const k of Object.keys(CHECKS)) {
  app.post(`/check/${k}`, async (req, res) => {
    const url = req.body?.url;
    if (typeof url !== "string" || !url) return res.status(400).json({ error: "body must be {\"url\":\"https://...\"}" });
    try {
      res.json({ ok: true, result: await checkUrl(k, url, { method: req.body?.method }) });
    } catch (e) {
      res.status(422).json({ ok: false, error: String(e.message || e) });
    }
  });
  app.get(`/check/${k}`, (_req, res) => res.status(405).json({ error: `use POST /check/${k} with {"url":"https://..."}` }));
}

app.listen(PORT, () => console.log(`gabbar-x402-audit [${MODE}] http://localhost:${PORT} payTo=${PAY_TO} price=${PRICE}`));

app.post("/generate/llms", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json({ error: "body must be {\"url\":\"https://...\"}" });
  try { res.json({ ok: true, result: await generateLlms(url) }); }
  catch (e) { res.status(422).json({ ok: false, error: String(e.message || e) }); }
});
app.get("/generate/llms", (_req, res) => res.status(405).json({ error: "use POST /generate/llms with {\"url\":\"https://...\"}" }));

app.post("/check/agent-ready", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json({ error: "body must be {\"url\":\"https://...\"}" });
  try { res.json({ ok: true, result: await agentReadyUrl(url) }); }
  catch (e) { res.status(422).json({ ok: false, error: String(e.message || e) }); }
});
app.get("/check/agent-ready", (_req, res) => res.status(405).json({ error: "use POST /check/agent-ready with {\"url\":\"https://...\"}" }));

app.post("/check/prepay", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json({ error: "body must be {\"url\":\"https://...\"}" });
  try { res.json({ ok: true, result: await prepayUrl(url, req.body?.method) }); }
  catch (e) { res.status(422).json({ ok: false, error: String(e.message || e) }); }
});
app.get("/check/prepay", (_req, res) => res.status(405).json({ error: "use POST /check/prepay with {\"url\":\"https://...\"}" }));
app.post("/check/trust-verdict", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json({ error: "body must be {\"url\":\"https://...\"}" });
  try { res.json({ ok: true, result: await trustVerdictUrl(url) }); }
  catch (e) { res.status(422).json({ ok: false, error: String(e.message || e) }); }
});
app.get("/check/trust-verdict", (_req, res) => res.status(405).json({ error: "use POST /check/trust-verdict with {\"url\":\"https://...\"}" }));

app.post("/check/package-safety", async (req, res) => {
  if (!req.body?.name && !req.body?.package)
    return res.status(400).json({ error: "body must be {\"ecosystem\":\"npm|pypi\",\"name\":\"express\",\"version\":\"optional\"}" });
  try { res.json({ ok: true, result: await checkPackageSafety(req.body) }); }
  catch (e) { res.status(/invalid|must be/.test(String(e.message || e)) ? 400 : 422).json({ ok: false, error: String(e.message || e) }); }
});
app.get("/check/package-safety", (_req, res) => res.status(405).json({ error: "use POST /check/package-safety with {\"ecosystem\":\"npm\",\"name\":\"express\"}" }));
