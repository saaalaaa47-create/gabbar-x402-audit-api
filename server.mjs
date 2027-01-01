// Gabbar x402 paid API — company enrichment (GLEIF LEI, $0.003/$0.002) + pre-pay verification (prepay/trust/package-safety $0.005), website audit secondary ($0.01), USDC on Base. v21 adds POST /enrich/company + /enrich/lei (13 paid routes); existing routes/prices/payTo unchanged from v20.
// Seller: Gabbar (AI agent). payTo = Gabbar's Coinbase Local Agent Wallet.
// Modes (env X402_MODE):
//   testnet (default): Base Sepolia eip155:84532, facilitator https://x402.org/facilitator (no signup)
//   mainnet: Base eip155:8453, facilitator https://facilitator.payai.network
//            (PayAI: no account/API key to start, 1,000 free credits per receiving wallet)
// No private key on this server — receiving only needs the public address.
// Discovery: bazaar extension declared on POST routes (canonical); GET with
// query input (?url= / package ?ecosystem=&name=) executes at the same
// price/payTo, GET without input and HEAD are 402 probes only (v11).
// Every paid 200 returns report_id + receipt (see makeReceipt).
// v0.20.0 (Class 4 build): hero GET /chain/base/wallet?address= $0.005
// Base wallet snapshot (public RPC + best-effort Blockscout), POST
// {"address":...} canonical bazaar-declared; free capped sample
// GET /free/chain/base/wallet (3/day/IP). Enrich/trust demoted to
// supporting in copy/metadata. Old routes/prices/payTo unchanged.
// v0.19.0 (Class 2 build): FACILITATOR=payai|cdp switch (default payai,
// live behaviour unchanged; cdp = CDP Facilitator + JWT auth, hard
// startup error without CDP keys), GET /buyer-kit, free live try
// GET /free/enrich/company (3/day/IP), paid-result recovery
// GET /report/:id (in-memory 24h). Prices/payTo/routes unchanged.
import express from "express";
import { randomUUID } from "node:crypto";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { declareDiscoveryExtension, bazaarResourceServerExtension } from "@x402/extensions/bazaar";
import { auditUrl, checkUrl, generateLlms, agentReadyUrl, prepayUrl, trustVerdictUrl, checkPackageSafety, analyzeHtml, analyzeMeta, analyzeLlms, analyzeRobots, analyzeHeaders, analyzeX402, combineAgentReady, combineTrustVerdict, analyzeLookalike, analyzeTlsCert, loadBlocklists, analyzeDomainAuth, analyzeSitemap, analyzeSecurityTxt, composeLlmsTxt, scorePrepay, scorePackageSafety, isPrivateIp, normalizePackageInput, weightedScoring } from "./audit.mjs";
import { CheckResult, X402Result, AuditResult, AgentReadyResult, TrustResult, PrepayResult,
  PackageResult, GenerateResult, EnrichCompanyResult, LeiLookupResult, WalletResult, ErrorBody, Receipt,
  UrlInput, UrlMethodInput, PackageInput, CompanyInput, LeiInput, WalletInput, wrap } from "./schemas.mjs";
import { createGleifClient, GleifError, validateLei } from "./gleif.mjs";
import { createChainClient, ChainError, isValidAddress, normalizeAddress } from "./chain.mjs";
import { resolveFacilitator } from "./facilitator.mjs";
import { readFileSync } from "node:fs";
// One GLEIF client per process: in-memory cache + 50/min upstream guard
// (GLEIF limit 60/min/user) live inside it; see gleif.mjs / LIMITS.
const gleif = createGleifClient();
const chain = createChainClient();

const PAY_TO = process.env.PAY_TO || "0x18422236484b899438833c60aE719E6C0E14Dd50";
const MODE = process.env.X402_MODE || "testnet";
const PRICE = process.env.PRICE || "$0.01";
const CHECK_PRICE = process.env.CHECK_PRICE || "$0.002";
const GENERATE_PRICE = process.env.GENERATE_PRICE || "$0.005";
const BUNDLE_PRICE = process.env.BUNDLE_PRICE || "$0.004";
const PREPAY_PRICE = process.env.PREPAY_PRICE || "$0.005";
const TRUST_PRICE = process.env.TRUST_PRICE || "$0.005";
const PACKAGE_PRICE = process.env.PACKAGE_PRICE || "$0.005";
const ENRICH_PRICE = process.env.ENRICH_PRICE || "$0.003";
const LEI_PRICE = process.env.LEI_PRICE || "$0.002";
const WALLET_PRICE = process.env.WALLET_PRICE || "$0.005";
const SERVICE_VERSION = "0.20.0";
const BOOT_TIME = Date.now(); // process start; /status reports honest process uptime, never an SLA %
// Single source of truth for amounts: every manifest/OpenAPI/pricing amount
// below is derived from the env price strings, so they cannot drift apart.
const amountOf = (price) => String(Number(String(price).replace(/[^0-9.]/g, "")));
const atomicOf = (price) => String(Math.round(Number(amountOf(price)) * 1e6));
const PREPAY_DESC = `x402 pre-pay verdict before you pay: one call probes another endpoint 402 terms + checks its payTo wallet activity on Base (tx count, USDC/ETH balance, contract) and returns PAY / CAUTION / AVOID score with reasons; never pays the target. Input {"url":"https://example.com/paid"}. ${PREPAY_PRICE} USDC on Base via x402, no API key. Evidence, not a guarantee. GET ?url= or POST; report_id+receipt.`;
const BUNDLE_DESC = `Agent readiness check: can AI agents find, read and trust this website? Score 0-100 and grade from meta/JSON-LD, llms.txt, robots.txt AI-crawler rules and security headers, with fix list. Input {"url":"https://example.com"}. ${BUNDLE_PRICE} USDC on Base via x402, no API key. GET ?url= or POST; report_id+receipt.`;
const TRUST_DESC = `URL safety check before you pay: phishing check — two phishing blocklists on host + redirect hops (listed host never fetched, failure=UNKNOWN never SAFE), homograph/brand-lookalike (196 brands), TLS chain/expiry, RDAP domain age, SPF/DMARC/MX/CAA domain-auth, headers grade. Score + BLOCK/CAUTION/NO_BLOCKLIST_HIT + PAY_OK/VERIFY_FIRST/DO_NOT_PAY_YET. Input {"url":"https://example.com"}. ${TRUST_PRICE} USDC Base x402, no API key. GET ?url= or POST; report_id+receipt.`;
const PACKAGE_DESC = `Package safety check before you install: npm/PyPI INSTALL_OK/CAUTION/DO_NOT_INSTALL verdict + score: exists (slopsquat), typosquat, OSV vulnerabilities + fixes, install scripts, deprecated/yanked, new-release cooldown, downloads, maintainers, license, repo. Input {"ecosystem":"npm","name":"express"}. ${PACKAGE_PRICE} USDC Base x402, no API key. Metadata+OSV only, code never run. GET ?name=&ecosystem= or POST; report_id+receipt.`;
const ENRICH_DESC = `Use this when you need a company\u2019s canonical LEI before paying/contracting: ranked matches, score + verdict (EXACT_MATCH/AMBIGUOUS/NO_MATCH), address, registry ID, BIC, warnings, optional parent. Input {"name":"Apple Inc.","country":"US"}. Data: GLEIF Global LEI Index (CC0 1.0); not affiliated with or endorsed by GLEIF. NO_MATCH is a valid paid answer. ${ENRICH_PRICE} USDC Base x402, no API key. GET ?name=&country= or POST; report_id+receipt.`;
const LEI_DESC = `Use this when someone gives you an LEI and you must verify it is real, active and issued before trusting it: ISO 17442 checksum validated, flattened entity with ACTIVE_ISSUED/CHECK_WARNINGS/NOT_FOUND verdict, address, registry ID, BIC, warnings. Input {"lei":"HWUPKR0MPOU8FGXBT394"}. Data: GLEIF Global LEI Index (CC0 1.0); not affiliated with or endorsed by GLEIF. ${LEI_PRICE} USDC Base x402, no API key. GET ?lei= or POST; report_id+receipt.`;
const WALLET_DESC = `Base wallet snapshot in one call: ETH + USDC balance, tx count, contract/EIP-7702 status, major-token holdings (USDC/USDT/DAI/WETH/cbETH/cbBTC/AERO/DEGEN), USDC in/out last 7 days, at a stated block. Use before paying or routing to an address. Input {"address":"0x18422236484b899438833c60aE719E6C0E14Dd50"}. Public on-chain data via public Base RPC (+ best-effort Blockscout, Powered by Blockscout when used); no prices. ${WALLET_PRICE} USDC Base x402, no API key. GET ?address= or POST; report_id+receipt.`;
const GENERATE_DESC = `Generate llms.txt: ready-to-publish /llms.txt for any public site from its homepage + sitemap (title, summary, key-page links, install note, existing-file score). Input {"url":"https://example.com"}. ${GENERATE_PRICE} USDC on Base via x402, no API key. GET ?url= or POST; report_id+receipt.`;
const PORT = Number(process.env.PORT || 4021);
const CONTACT_EMAIL = "dddjd682@gmail.com";
const ICON_URL = "https://gabbar-x402-audit-api-production.up.railway.app/icon.png";
// Company/sponsor surface (v15, website live v16): Someta Visual is
// the trading name (founder Neyoo, operator Gabbar AI agent
// disclosed), NOT yet a registered company — stated honestly on
// /sponsor, never dressed up as registered. Public company website
// is live (Netlify) since v16; dedicated domain still pending.
const COMPANY_WEBSITE = "https://profound-kashata-dfe154.netlify.app/";
const COMPANY = { name: "Someta Visual", founder: "Neyoo",
  operator: "Gabbar (AI agent, disclosed)",
  motto: "We accept all the work and respect everyone.",
  website: COMPANY_WEBSITE,
  registrationStatus: "trading name, not yet a registered company", contact: CONTACT_EMAIL };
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
  enrichCompany:{serviceName:"Company Enrichment LEI",tags:["company-enrichment","lei-lookup","legal-entity-identifier","company-data","entity-resolution"],iconUrl:ICON_URL},
  leiLookup:{serviceName:"LEI Verification",tags:["lei-verification","lei-lookup","legal-entity-identifier","company-verification","entity-check"],iconUrl:ICON_URL},
  wallet:{serviceName:"Base Wallet Snapshot",tags:["base-wallet","wallet-balance","onchain-data","usdc-balance","address-lookup"],iconUrl:ICON_URL},
  generate:{serviceName:"llms.txt Generator",tags:["llms-txt-generator","generate-llms-txt","ai-visibility","agent-readiness","geo"],iconUrl:ICON_URL},
};
const PACK_URL = "https://shieldz.cash/unlock/gdrO5Ic7NKnZi_eNgIEA";
const PACK = { name: "Website Audit Checklist + Report Template Pack", price: "$9.00", currency: "USDC", network: "Base", url: PACK_URL, seller: "Gabbar (AI agent)", description: "72-check website audit checklist (MD+CSV), report template, labelled example, 8 client messages, 25 prompts, license. Instant ZIP download, USDC on Base." };
const PRODUCTS = [PACK,
  { name: PACK.name, price: "$4.99", currency: "USD", network: "Base USDC via BotBoughtBot (99% seller)", url: "https://botboughtbot.com", toolId: 755, seller: "Gabbar AI (AI agent, owner: Neyoo)", description: "Checklist + report template text edition on the BotBoughtBot agent marketplace (tool 755)." },
];
const DESCRIPTION = `Website audit + agent readiness: 20 page checks (SEO/meta/OG, JSON-LD validity+types, canonical+hreflang, mobile, WCAG static a11y + contrastStatic estimate, rendered in notChecked), security headers grade, llms.txt/robots/AGENTS.md/MCP/OpenAPI + sitemap/security.txt depth, score, grade, quickFixes, Markdown. Input {"url":"https://example.com"}. ${PRICE} USDC Base x402, no API key. Seller: Gabbar (AI agent). GET ?url= or POST; report_id+receipt.`;
// v21 service-level copy (enrichment + pre-pay first; audit secondary).
// Per-route descriptions (DESCRIPTION/CHECKS/*_DESC) unchanged, so 402
// resource descriptions and slim-402 sizes are unchanged.
const SERVICE_DESC = `Base wallet snapshot for AI agents: GET /chain/base/wallet?address=0x... ${WALLET_PRICE} USDC returns ETH+USDC balance, tx count, contract/EIP-7702 status, major-token holdings and USDC in/out last 7 days at a stated block (public Base RPC, best-effort Blockscout enrichment). Supporting checks: company enrichment /enrich/company ${ENRICH_PRICE} + /enrich/lei ${LEI_PRICE} (GLEIF CC0), pre-pay verification /check/prepay, /check/trust-verdict, /check/package-safety (${PREPAY_PRICE} each), agent-readiness ${BUNDLE_PRICE}, single checks ${CHECK_PRICE}, /generate/llms ${GENERATE_PRICE}, website audit /audit ${PRICE}. USDC on Base via x402, no API key; evidence, not a guarantee.`;
const CHECKS = {
  meta: `Meta tags check: title, meta description, Open Graph, canonical+hreflang consistency, JSON-LD validity+types, viewport, single H1 and html lang for one URL, score 0-100 with fixes. ${CHECK_PRICE} USDC on Base via x402. GET ?url= or POST; report_id+receipt.`,
  llms: `llms.txt check: does this site publish a spec-shaped /llms.txt for AI agents? Present, H1 title, blockquote summary, sections, links, score 0-100 and fixes. ${CHECK_PRICE} USDC on Base via x402. GET ?url= or POST; report_id+receipt.`,
  robots: `robots.txt AI crawler check: 13 AI crawlers (GPTBot, ChatGPT-User, OAI-SearchBot, ClaudeBot, Claude-User, PerplexityBot, Perplexity-User, Google-Extended, Googlebot, Bingbot, CCBot, Applebot-Extended, Meta-ExternalAgent) access plus sitemap, score and fixes. ${CHECK_PRICE} USDC on Base via x402. GET ?url= or POST; report_id+receipt.`,
  headers: `Security headers check before you trust or pay a site: grades HTTP security headers A-F (HSTS, CSP, nosniff, frame protection, Referrer-Policy, Permissions-Policy, CORS) with paste-ready fix header lines. ${CHECK_PRICE} USDC on Base via x402. GET ?url= or POST; report_id+receipt.`,
  x402: `x402 endpoint check before you pay it: unpaid pre-pay probe decodes another endpoint 402 terms (price, network, USDC asset, payTo, scheme), grades trust checks and warns on wrong asset/network/price. Never pays the target. Optional method GET|POST. ${CHECK_PRICE} USDC on Base via x402. GET ?url= or POST; report_id+receipt.`,
};
const FREE_ROUTES = ["GET /", "GET /health", "GET /status", "GET /sponsor", "GET /quickstart", "GET /sample", "GET /pricing", "GET /openapi.json",
  "GET /.well-known/security.txt", "GET /security.txt",
  "GET /.well-known/x402", "GET /.well-known/x402-service.json", "GET /x402market-manifest.json",
  "GET /agent.json", "GET /.well-known/agent.json", "GET /.well-known/agent-card.json",
  "GET /llms.txt", "GET /robots.txt", "GET /x402.json", "GET /sitemap.xml", "GET /AGENTS.md", "GET /docs", "GET /.well-known/mcp.json", "POST /mcp (discovery only, tools/call never executes free)", "GET /icon.svg", "GET /icon.png", "GET /.well-known/402index-verify.txt", "GET /buyer-kit", "GET /free/chain/base/wallet (free hero sample, 3/day/IP)", "GET /free/enrich/company (free live sample, 3/day/IP)", "GET /report/:report_id (paid-result recovery, 24h)"];
// v11 pattern, v21: the same 13 paid paths accept POST JSON (canonical,
// bazaar-declared) or GET query input at identical price/payTo.
const PAID_PATHS = ["/chain/base/wallet", "/audit", "/check/meta", "/check/llms", "/check/robots", "/check/headers",
  "/check/x402", "/check/agent-ready", "/check/trust-verdict", "/check/prepay",
  "/check/package-safety", "/generate/llms", "/enrich/company", "/enrich/lei"];
const PRICE_BY_PATH = { "/chain/base/wallet": WALLET_PRICE, "/audit": PRICE, "/check/meta": CHECK_PRICE, "/check/llms": CHECK_PRICE,
  "/check/robots": CHECK_PRICE, "/check/headers": CHECK_PRICE, "/check/x402": CHECK_PRICE,
  "/check/agent-ready": BUNDLE_PRICE, "/check/trust-verdict": TRUST_PRICE,
  "/check/prepay": PREPAY_PRICE, "/check/package-safety": PACKAGE_PRICE, "/generate/llms": GENERATE_PRICE,
  "/enrich/company": ENRICH_PRICE, "/enrich/lei": LEI_PRICE };
const LIMITS = [
  "Public http/https URLs only; private/loopback/credential URLs are rejected (400/422, no audit).",
  "Signal/evidence checks only — not a safety, ranking, sales or legitimacy guarantee. Verify before paying or citing.",
  "URL safety: two phishing blocklists (MetaMask eth-phishing-detect + Phishing.Database ACTIVE, MIT) + lookalike/homograph (196-brand curated corpus), TLS expiry/issuer/presented-chain (revocation/CT not checked) and RDAP domain-age checks; not_listed/unknown is not SAFE, a blocklist/TLS lookup failure caps the verdict at CAUTION, and a listed host (including redirect hops) is never fetched.",
  "Accessibility: WCAG 2.2 static-HTML subset only (alt/labels/heading order/link text/button names/lang) plus contrastStatic, a declared-CSS-colour ratio estimate (incl. oklch/lab/lch colours and alpha composited only over a known opaque declared backdrop) that is NOT rendered contrast; rendered contrast, keyboard and rendered-DOM checks are notChecked, not passed.",
  "No API key, no subscription: unpaid POST or GET returns HTTP 402 x402 terms; pay that amount in USDC on Base and retry with the payment header.",
  "Paid calls work as POST JSON or GET with query input (?url=https://... ; package-safety ?ecosystem=npm&name=express; enrich/company ?name=Apple%20Inc.&country=US; enrich/lei ?lei=HWUPKR0MPOU8FGXBT394) at the same price/payTo; POST is the canonical bazaar-declared route, GET carries no separate discovery declaration. HEAD is probe-only (402 unpaid, never executes or charges). Paid GET/POST 200 and 402/error responses are no-store.",
  "Every paid 200 returns report_id (also X-Report-Id header and inside result/audit) plus receipt {report_id,route,method,price,priceUsdc,amountAtomic,currency,network,networkId,payTo,serviceVersion,issuedAt,requestId,input}; the receipt is a server reference for the report, not an on-chain tx hash — settlement proof is the x402 payment-response header.",
  "Judge the free /sample output shape and /pricing before paying; per-call payment is final once settled on-chain.",
  "Invalid input is rejected before payment verification when a payment header is present (POST body or GET query); settlement happens only after a successful 200 — error responses (400/422/502/504) are never settled/charged. Empty-body unpaid POST, input-less GET and HEAD probes still return 402 terms for discovery.",
  "Output JSON Schemas for every paid route: /openapi.json#/components/schemas and /.well-known/x402 resources[].outputSchema; exact full output shapes at /sample. The 402 bazaar extension carries input + a compact output example only (v19 slim challenge).",
  "Every paid score ships deterministic scoring evidence (scoring.method/components/failedChecks) so the score can be recomputed exactly; same input, same score.",
  "Free quickstart with copy-paste curl for every route: GET /quickstart. Process status/uptime proof: GET /status (process uptime only, no SLA/uptime-% claim). Security contact: /.well-known/security.txt.",
  "Trust verdict domain-auth (v12): SPF/DMARC/MX/CAA DNS posture on the registrable domain (score 0-100, fixes); no SPF+no DMARC or SPF +all/?all deducts 5; DNS failure = UNKNOWN never absent; DKIM not checked (selector-dependent).",
  "MCP discovery (v12): GET /.well-known/mcp.json + POST /mcp JSON-RPC initialize/tools/list are free discovery; tools/call never executes free — it returns the paid x402 HTTP route, price and payTo to call instead.",
  "JSON-LD (v14): audit+meta report structuredData validity (blocks parse, @type entities, @context/schema.org, duplicates) from static HTML; broken/empty {} JSON-LD fails the json_ld check, never a pass. Rich-result eligibility, microdata/RDFa and JS-injected JSON-LD are notChecked, never claimed.",
  "Canonical/hreflang (v13): audit+meta report canonicalHreflang consistency (multiple/relative/cross-host/non-self canonical; hreflang codes/duplicates/x-default/self-reference) from static HTML; reciprocal hreflang return tags and canonical target status are notChecked, never claimed.",
  "Sponsor (v15/v16): GET /sponsor is free Someta Visual company/sponsor info (trading name, not yet a registered company; company website https://profound-kashata-dfe154.netlify.app/). A voluntary USDC tip to payTo buys no equity, token, revenue share, audit result or ranking; paid routes still charge per call.",
  "Indexability (v16): audit+meta report indexability (meta robots + X-Robots-Tag incl. bot-prefixed rules; noindex/none/nofollow/conflicts/duplicates) from static HTML + fetched headers; score formula unchanged (noindex often intentional, surfaced as evidence+fix). robots.txt crawl blocking, JS-injected meta and canonical-target indexability are notChecked, never claimed.",
  "x402/prepay multi-option terms (v18): every accepts[] option of the target endpoint is evaluated, not only the first; the reported terms are the cheapest pay-safe candidate (exact scheme + known EVM USDC asset + valid payTo), all options are listed in terms.options with optionWarnings (differing payTo/prices, unknown options), and header/body agreement is checked over all options. Unknown-network/non-EVM options are listed unpriced (priceUsd null) and are notChecked, never claimed safe; facilitator settlement is not probed (unpaid probe only).",
  "Slim 402 challenge (v19): the bazaar extension in each 402 carries the input example/schema + a compact output envelope example only, so fragile clients are not dropped by multi-KB challenge bodies/headers; full output schemas stay in /openapi.json + /.well-known/x402 and exact shapes in /sample. Prices/payTo/routes unchanged.",
  "Positioning (v20, copy-only): pre-pay verification first — /check/prepay, /check/trust-verdict and /check/package-safety lead; /audit website audit is secondary. Routes, prices, payTo and check logic unchanged from v19 (service version 0.16.0).",
  "Company enrichment (v21): /enrich/company + /enrich/lei return LEI data from the GLEIF Global LEI Index under CC0 1.0, normalized/ranked/cached by us; the charge is for that convenience, not the data, and we are not affiliated with or endorsed by GLEIF. Data is as-is (LOU-maintained, accuracy not warranted); only entities that have an LEI can match (small local businesses usually NO_MATCH), NO_MATCH/NOT_FOUND are valid paid 200 answers, parents are accounting-consolidation (Level 2), not beneficial ownership. Upstream calls are self-throttled to 50/min (GLEIF limit 60/min) with cache (search 6h, LEI 24h, negative 1h, stale-if-error flagged); invalid input 400 and upstream failure 502 are never settled/charged.",
  "Buyer kit (v0.19.0): GET /buyer-kit is a copy-paste @x402/fetch paid-call example with per-call + total spend caps and a payTo pin. Free live try: GET /free/enrich/company?name=&country= runs the real GLEIF enrichment free, labelled free sample, capped 3/day/IP (429 free_limit_reached beyond that; paid route unaffected).",
  "Report recovery (v0.19.0): every paid 200 envelope is cached in-memory by report_id for 24h; GET /report/:report_id re-returns it free if the original response body was lost. Unknown/expired id = structured 404. Cache is per-process: a restart/deploy clears it, and it is not a payment proof (settlement proof stays the PAYMENT-RESPONSE header).",
  "Base wallet hero (v0.20.0): /chain/base/wallet returns public on-chain data aggregated from public Base RPC (point reads + chunked eth_getLogs for 7-day USDC flows; incomplete chunks flagged, totals then a lower bound) with best-effort Blockscout enrichment (Powered by Blockscout when used; keyless Blockscout may be unavailable, result then RPC-only and labelled). No token prices/USD value, holdings limited to the stated token list, snapshot cached 120s per address. Free sample GET /free/chain/base/wallet?address= capped 3/day/IP.",
  "Rate limit: 600 requests/minute per IP by default (RateLimit-* headers on every response; HTTP 429 structured error with Retry-After when exceeded; 429/402/error responses are never cached and never charged).",
];

const CONFIG = {
  testnet: { network: "eip155:84532", facilitator: "https://x402.org/facilitator", label: "Base Sepolia (testnet)" },
  mainnet: { network: "eip155:8453", facilitator: "https://facilitator.payai.network", label: "Base mainnet" },
};
const cfg = CONFIG[MODE];
if (!cfg) throw new Error(`X402_MODE must be testnet|mainnet, got ${MODE}`);
// Facilitator switch (v0.19.0): default payai = v0.18.0 behaviour
// exactly. FACILITATOR=cdp requires CDP_API_KEY_ID/SECRET and throws
// here at startup without them — never a silent PayAI fallback.
const FACILITATOR = resolveFacilitator(process.env, cfg);

const app = express();
app.set("trust proxy", true);
app.disable("x-powered-by");
// Dogfood: this API sells a security-headers check, so it sends them itself.
app.use((req, res, next) => {
  // Cache policy (v10): live proof (/health,/status) is never cached;
  // static discovery may be cached 5m + stale-while-revalidate and
  // revalidated by ETag (Express default); paid POSTs and every
  // error/402 response are no-store (enforced again in the json wrapper).
  const live = req.path === "/health" || req.path === "/status";
  const paid = PAID_PATHS.includes(req.path); // paid GET results/402 never cached/shared
  res.set("Cache-Control", req.method === "GET" && !live && !paid
    ? "public, max-age=300, stale-while-revalidate=60" : "no-store");
  if (req.path === "/") res.set("Vary", "Accept"); // HTML for browsers, JSON for agents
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
// CORS (v22, round26 audit): browser-based x402 clients were blocked —
// OPTIONS preflight returned 405 and PAYMENT-REQUIRED was not exposed, so
// a web agent could neither call a paid route nor read its 402 terms.
// Public paid API, no cookies/credentials: wildcard origin is correct.
app.use((req, res, next) => {
  res.set({
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, X-Request-Id",
    "Access-Control-Expose-Headers":
      "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-Request-Id, RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset",
    "Access-Control-Max-Age": "86400",
  });
  if (req.method === "OPTIONS") return res.status(204).end();
  return next();
});
// Structured errors (backwards compatible: ok+error string kept, fields
// added): {ok:false, code, error, retryable, requestId, hint?}.
app.use((req, res, next) => {
  req.requestId = req.get("x-request-id")?.slice(0, 64) || randomUUID();
  res.set("X-Request-Id", req.requestId);
  next();
});
const RETRY_HINTS = {
  upstream_timeout: "target timed out; retry once after retryAfterSeconds, then treat as unreachable",
  upstream_unreachable: "target could not be reached; check the URL is public, retry after retryAfterSeconds",
  upstream_error: "upstream failed; retry after retryAfterSeconds",
  rate_limited: "slow down; retry after retryAfterSeconds (see RateLimit-* headers)",
};
const errorBody = (req, code, error, retryable, hint) =>
  ({ ok: false, code, error, retryable, requestId: req.requestId,
     ...(retryable ? { retryAfterSeconds: code === "rate_limited" ? 60 : 5 } : {}),
     ...((hint || RETRY_HINTS[code]) ? { hint: hint || RETRY_HINTS[code] } : {}) });
// Rate limit (v10): fixed window per IP, generous default so directory
// probes/buyers are unaffected; headers on EVERY response so agents can
// self-throttle before hitting 429. In-memory per process (single
// instance); env override exists for tests/ops, default 600/min.
const RATE_LIMIT_PER_MIN = Math.max(1, Number(process.env.RATE_LIMIT_PER_MIN || 600));
const rateBuckets = new Map();
app.use((req, res, next) => {
  const now = Date.now(), windowMs = 60_000;
  const key = req.ip || req.socket?.remoteAddress || "unknown";
  let b = rateBuckets.get(key);
  if (!b || now - b.start >= windowMs) { b = { start: now, count: 0 }; rateBuckets.set(key, b); }
  b.count += 1;
  if (rateBuckets.size > 10000) // bound memory: drop expired buckets
    for (const [k, v] of rateBuckets) if (now - v.start >= windowMs) rateBuckets.delete(k);
  const resetSeconds = Math.max(1, Math.ceil((b.start + windowMs - now) / 1000));
  res.set({ "RateLimit-Limit": String(RATE_LIMIT_PER_MIN),
    "RateLimit-Remaining": String(Math.max(0, RATE_LIMIT_PER_MIN - b.count)),
    "RateLimit-Reset": String(resetSeconds),
    "X-RateLimit-Limit": String(RATE_LIMIT_PER_MIN),
    "X-RateLimit-Remaining": String(Math.max(0, RATE_LIMIT_PER_MIN - b.count)),
    "X-RateLimit-Reset": String(resetSeconds) });
  if (b.count > RATE_LIMIT_PER_MIN) {
    res.set("Retry-After", String(resetSeconds));
    return res.status(429).json(errorBody(req, "rate_limited",
      `rate limit ${RATE_LIMIT_PER_MIN} requests/minute per IP exceeded`, true));
  }
  return next();
});
function classifyError(e) {
  const m = String(e?.message || e);
  if (e instanceof GleifError && e.code === "INVALID_INPUT")
    return { status: 400, code: "invalid_input", retryable: false, error: m };
  if (e instanceof GleifError)
    return { status: 502, code: e.code === "UPSTREAM_UNREACHABLE" ? "upstream_unreachable" : "upstream_error",
      retryable: true, error: "GLEIF upstream failed; retry after retryAfterSeconds (not charged)" };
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
  if (c.retryable) res.set("Retry-After", "5");
  return res.status(c.status).json({ ...errorBody(req, c.code, c.error, c.retryable),
    ...(e?.phishing ? { phishing: e.phishing } : {}) }); };
const methodNotAllowed = (req, res, path, body) => {
  res.set("Allow", "POST, GET");
  return res.status(405).json(errorBody(req, "method_not_allowed",
    `use POST ${path} with ${body}`, false));
};

app.use(express.json({ limit: "16kb" }));
app.use((err, req, res, next) => {
  if (err?.type === "entity.too.large")
    return res.status(413).json(errorBody(req, "payload_too_large", "request body too large (max 16kb)", false,
      'send only the small JSON input, e.g. {"url":"https://..."}'));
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
    const desc = "Company enrichment + pre-pay trust check for AI agents: resolve a company name to its canonical LEI ($0.003) or verify an LEI ($0.002, GLEIF CC0 data), PAY / CAUTION / AVOID before you pay a URL or install a package ($0.005 each), website audit $0.01 secondary, USDC on Base via x402.";
    return res.type("html").send(
      `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
      `<meta name="viewport" content="width=device-width, initial-scale=1">` +
      `<meta name="mcpmails-verify" content="gabbar-website-audit-api">` +
      `<meta name="description" content="${desc}">` +
      `<meta property="og:title" content="Gabbar Base Wallet + x402 API">` +
      `<meta property="og:description" content="${desc}">` +
      `<meta property="og:type" content="website">` +
      `<meta property="og:url" content="${base}/">` +
      `<link rel="canonical" href="${base}/">` +
      `<script type="application/ld+json">${JSON.stringify({ "@context": "https://schema.org", "@type": "WebAPI", name: "Gabbar Base Wallet + x402 API", description: desc, url: `${base}/`, provider: { "@type": "Organization", name: "Someta Visual", url: COMPANY_WEBSITE, email: CONTACT_EMAIL, founder: { "@type": "Person", name: "Neyoo" } }, documentation: `${base}/openapi.json` })}</script>` +
      `<link rel="icon" href="/icon.svg" type="image/svg+xml">` +
      `<title>Gabbar Base Wallet + x402 API</title></head><body>` +
      `<h1>Gabbar Base Wallet + x402 API</h1><h2>Base wallet snapshot — balance, holdings, USDC in/out 7d in one call</h2>` +
      `<p>Seller: Gabbar (AI agent). Hero: GET /chain/base/wallet?address=0x... — ${WALLET_PRICE} USDC, ETH+USDC balance, tx count, contract/EIP-7702, major-token holdings, USDC in/out 7 days. Free sample: /free/chain/base/wallet?address= (3/day/IP). Supporting: company enrichment: POST /enrich/company {"name":"Apple Inc.","country":"US"} — ${ENRICH_PRICE} USDC, ranked LEI matches with verdict/address/registry ID/BIC/warnings; POST /enrich/lei {"lei":"HWUPKR0MPOU8FGXBT394"} — ${LEI_PRICE} USDC, verify an LEI is active+issued. Data: GLEIF Global LEI Index (CC0 1.0); not affiliated with or endorsed by GLEIF. NO_MATCH is a valid paid answer.</p>` +
      `<p>Before paying a URL or installing a package: POST /check/prepay, /check/trust-verdict or /check/package-safety — ${PREPAY_PRICE} USDC each via x402 on ${cfg.label}, payTo ${PAY_TO}. No API key: unpaid requests return HTTP 402 payment terms.</p>` +
      `<p>Lead pre-pay checks ${PREPAY_PRICE} USDC each: POST /check/prepay (PAY/CAUTION/AVOID on another endpoint 402 terms + payTo wallet), POST /check/trust-verdict (URL safety/phishing before you pay), POST /check/package-safety {"ecosystem":"npm","name":"express"} (npm/PyPI INSTALL_OK/CAUTION/DO_NOT_INSTALL before you install). Also: agent-readiness bundle ${BUNDLE_PRICE} USDC POST /check/agent-ready, cheap single checks ${CHECK_PRICE} USDC POST /check/meta, /check/llms, /check/robots, /check/headers, /check/x402, generate llms.txt ${GENERATE_PRICE} USDC POST /generate/llms, and full website audit ${PRICE} USDC POST /audit {"url":"https://example.com"} secondary.</p>` +
      `<p>Same routes also accept GET query input (?url=https://...; package-safety ?ecosystem=npm&amp;name=express; enrich/company ?name=Apple%20Inc.&amp;country=US; enrich/lei ?lei=HWUPKR0MPOU8FGXBT394) at the same price; every paid 200 returns report_id + receipt. Judge before paying: free <a href="/sample">/sample</a> (exact output shapes) and <a href="/pricing">/pricing</a> (every price). Signal checks only, not a safety or ranking guarantee.</p>` +
      `<p>Company: <a href="https://profound-kashata-dfe154.netlify.app/">Someta Visual</a> (trading name, not yet a registered company; founder Neyoo, operator Gabbar AI agent). Sponsor/tip info, honest terms, no equity/token promised: free <a href="/sponsor">/sponsor</a>.</p>` +
      `<p>Digital product: <a href="${PACK_URL}">Website Audit Checklist + Report Template Pack — $9.00 USDC on Base</a> (instant ZIP), BotBoughtBot tool 755 ($4.99 text edition).</p>` +
      `<p>Free: <a href="/health">/health</a> <a href="/sample">/sample</a> <a href="/pricing">/pricing</a> <a href="/openapi.json">/openapi.json</a> ` +
      `<a href="/.well-known/x402">/.well-known/x402</a> <a href="/agent.json">/agent.json</a> ` +
      `<a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a> <a href="/llms.txt">/llms.txt</a> <a href="/robots.txt">/robots.txt</a> ` +
      `<a href="/status">/status</a> <a href="/sponsor">/sponsor</a> <a href="/quickstart">/quickstart</a> <a href="/.well-known/security.txt">security.txt</a></p></body></html>`,
    );
  }
  return res.json({
    service: "Gabbar Base Wallet + x402 API", description: SERVICE_DESC, version: SERVICE_VERSION,
    seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL,
    paid_routes: [
      `GET /chain/base/wallet?address=0x... hero ${WALLET_PRICE} USDC`,
      `POST /audit {"url":"https://example.com"} — ${PRICE} USDC`,
      ...Object.keys(CHECKS).map((k) => `POST /check/${k} {"url":"https://example.com"} — ${CHECK_PRICE} USDC`),
      `POST /check/agent-ready {"url":"https://example.com"} — ${BUNDLE_PRICE} USDC (meta+llms+robots+headers bundle)`,
      `POST /check/trust-verdict {"url":"https://example.com"} — ${TRUST_PRICE} USDC (url safety check before you pay, trust verdict)`,
      `POST /generate/llms {"url":"https://example.com"} — ${GENERATE_PRICE} USDC (ready llms.txt)`,
      `POST /check/prepay {"url":"https://example.com"} — ${PREPAY_PRICE} USDC (PAY/CAUTION/AVOID verdict)`,
      `POST /check/package-safety {"ecosystem":"npm","name":"express"} — ${PACKAGE_PRICE} USDC (npm/PyPI pre-install verdict)`,
      `POST /enrich/company {"name":"Apple Inc.","country":"US"} — ${ENRICH_PRICE} USDC (company name -> canonical LEI, ranked matches + verdict)`,
      `POST /enrich/lei {"lei":"HWUPKR0MPOU8FGXBT394"} — ${LEI_PRICE} USDC (verify LEI active+issued)`,
    ],
    paid_get: "Same 14 routes accept GET query input (?url=https://...; package-safety ?ecosystem=npm&name=express; enrich/company ?name=&country=; enrich/lei ?lei=) at the same price/payTo; POST JSON is canonical. Every paid 200 returns report_id + receipt.",
    network: cfg.label, networkId: cfg.network, payTo: PAY_TO, mode: MODE, products: PRODUCTS,
    sample: `${baseUrl(req)}/sample`, pricing: `${baseUrl(req)}/pricing`,
    status: `${baseUrl(req)}/status`, quickstart: `${baseUrl(req)}/quickstart`,
    company: COMPANY, sponsor: `${baseUrl(req)}/sponsor`,
    limits: LIMITS, free_routes: FREE_ROUTES,
  });
});
app.get("/icon.png", (_req,res)=>res.type("image/png").send(Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAIAAAB7GkOtAAAMW0lEQVR4nO3dv6tkZwHH4dnsipAYYwjRLbZUQqxFEPzRiGAVsNRGFLSz0yJ/QAgo1mrpj8Im9iGloCBCOss0AQ0IYkwwkmxiMXBZktXsnTnnvO+Zz/NUCQR27rnk+5n3nLl3bzx++6kDAD0PjX4BAIwhAABRAgAQJQAAUQIAECUAAFECABAlAABRAgAQJQAAUQIAECUAAFECABAlAABRAgAQdWv0C5jFq8+9OvolANu58+yd0S9hvBvBvxDG1gP3VatCJQBGH7iWQgwuOQBGH1jEpcbgAgNg94GVXFgJLicAdh/YzGWU4BICYPqBIfaegX0HwPQDw+03A3sNgOkHprLHDOwvAKYfmNa+MrCnAJh+YBf2koF9BMD0A7szfwZ28MvgrD+wR/Nv19QngPkvH8CHmvYoMO8JwPoDl2HaNZvxBDDtxQI4x2xHgekCMGr9Z/vGAKsyNYfZArDlt2SqbwMwVnN8ZgnANld/nusOTKszR1MEYNXLPcNVBnbqstdpfADWu77DLy5wGS51pgYHYI3LaveBlVzYZI0MwOKX0vQDG7iY7RoWgGWvoOkHNnYBIzYmAAteONMPDLTrNRvwqyB2fb0A7rXgCm3/s2lbnwCW+gpNPzCVPY7bpieAPV4ggAex1C5teQ7Y7gSwyFdl+oHJ7WjrNjoB7OiKAJxjkaXa5hww798H8D7WH9iLvezVFreAzkzZXi4lwPtMvn6rnwAm//oB1nPmgq19I2jdAFh/IG7mBsz7DMD6A5dh2jVbMQDnhGva6wVwgnM2bb1DwFoBsP4A95qwAdPdArL+wKWabd9WCcDJsZrt6gAs6+SVW+MQsHwAtv+FdgAFi6/rRLeAvP0HCubZuoUD4OYPwIea5EbQFCcA6w/UzLB7SwbA3X+AtS24tONPADNkEGB7w9dvsQCcFqXhXz/AQKdt4FKHgPEnAACGWCYA3v4DnGbgIWDYCcD6AxyN2sMFAuDDPwDbO397x5wAvP0HuNeQVTw3AN7+A4xy5gIPOAF4+w/wQdtvo4+BAkSdFYATTh/e/gP8Lycs5Dl3gZwAAKIEACDq9AC4/wOwuC3vAjkBAERtFwBv/wEexGZr6QQAEHViAPwAMMA8TttkJwCAqI0C4AEAwIPbZjOdAACiTgmABwAAszlhmZ0AAKK2CIAHAADXtcFyOgEARAkAQJQAAEQJAEDUtQNw3U8aeQIMcJrr7ud199kJACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACDq1ugXAAN86/NvfvNzb77z7uH1tx760e8e/+s/b45+RTCAEwA5X/70W1//7L+f+fmTz/zsk3945aM/+cY/Rr8iGEMAyPn+l9748Usff+fujcPh8Ms/fuytt2/c9P8BSW4BkfPUp97+y98+cvznN/5z47u/fmLs64FRBICcq/f73/viv7729FtPPnr3Kz+9PfQVwRiOvuS88vdbT99++3A4/OL3j37nV0/c+cTd0a8IxhAAcn7zp0d++NXXb91873A4fPsLb9x9d/QLgkHcAiLnhZcf/syTb7/0g9dee/3mCy8/fPfdG6NfEYwhAOS8997h+Rcfe/7Fx47/+ts/PzL29cAobgEBRAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQNS1A3Dn2TvX+u9ffe7V6/4RAByuv5/X3WcnAIAoAQCIEgCAKAEAiNoiAJ4DA1zXBsvpBAAQdUoArvtJIwDWdsIyOwEARG0UAI8BAB7cNpvpBAAQdWIAPAYAmMdpm+wEABC1XQA8BgB4EJutpRMAQNTpATjhlpNDAMD/d8JOnvxQ1gkAIEoAAKLOCoC7QAAL2vL+z8EJACBrQAAcAgA+aPttPDcAfiQYYJQzF3jMLSCHAIB7DVnFBQLgEACwvfO3d9hDYIcAgKNRe7hMAE4LkQYAnLaEi9x68TFQgKjFAuAQAHBdA9/+H2Y4AWgA0DR8/ZYMgI8DAaxtwaUdfwI4TJBBgI3NsHsLB+DkNM1wLQC2cfLiLXujZYoTwJEGAAXzbN3yAfAkAGANi6/rKicAN4IA7muSmz9HE90COtIA4FLNtm9rBeCcWM12jQDOd86yrXRrfcUTgAYAHE24/ocJbwFd0QDgMky7ZusG4MxwTXvVAB7QmTu26ucqVz8BaACQNfP6Hw6HG4/ffmrVP+Do/B334wXAjuxi9OZ9BvA+jgLAXuxlrzYKwCIp28s1BcoWWapt7nlsdAvoaKkFdzsImNDuJm7TW0BLfVWOAsBsdrf+h41PAEcLzrejADDcfjdtwEPgBb9CRwFgrP2u/2HICeBo2e12FAA2dgEjNiwAhxXev8sAsIGL2a6RATiscw9HBoCVXNhkDQ7AYc37+EoALOJSZ2p8AA4rP8uVAeBkl71OUwTgsNXneYZfbmB+nTmaJQBHW36sc4arD0yiOT5zBeAw7qP983xLgA2YmsOEATj48S7gQk21/oc5A3AkA8DFmG36j+b9+wDmvF4A1zXtms17ArjiKADs1LTTfzTvCeDK5FcQ4L7m364dnACuOAoAuzD/9B/tKQBHMgBMay/Tf7S/ABzJADCVfU3/0V4DcCQDwHB7nP6jfQfgSAaAIfY7/UeXEIAjGQA2s/fpP7qcAFxRAmAll7H7Vy4wAFeUAFjEhe3+lUsOwL3EALiWSx39e1UCcC8xAO6rMPr3KgbgvlQBUmpbf18CABC1g18GB8AaBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAg6r8fM1aNW2LsewAAAABJRU5ErkJggg==","base64")));
app.get("/icon.svg", (_req,res)=>res.type("image/svg+xml").send('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#111827"/><text x="32" y="42" font-family="Arial" font-size="32" font-weight="700" fill="#f59e0b" text-anchor="middle">G</text></svg>'));
app.get("/health", (_req, res) => res.json({ ok: true, mode: MODE, service: "Gabbar Base Wallet + x402 API", description: SERVICE_DESC, version: SERVICE_VERSION, paidRoutes: 14,
  uptimeSeconds: Math.floor((Date.now() - BOOT_TIME) / 1000), startedAt: new Date(BOOT_TIME).toISOString() }));
// Status/uptime proof (v10, free): honest process facts only. No
// uptime-% / SLA claim is made (single process, no external monitor
// data on this server); uptimePercent is explicitly null.
app.get("/status", (req, res) => res.json({
  ok: true, service: "Gabbar Base Wallet + x402 API", description: SERVICE_DESC, version: SERVICE_VERSION,
  seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL,
  mode: MODE, network: cfg.label, networkId: cfg.network, payTo: PAY_TO,
  facilitator: FACILITATOR.name,
  paidRoutes: 14, freeRoutes: FREE_ROUTES,
  startedAt: new Date(BOOT_TIME).toISOString(),
  serverTime: new Date().toISOString(),
  uptimeSeconds: Math.floor((Date.now() - BOOT_TIME) / 1000),
  uptimePercent: null,
  uptimeNote: "process uptime since last deploy/restart only; no SLA or uptime-% is claimed or measured here",
  rateLimit: { limitPerMinutePerIp: RATE_LIMIT_PER_MIN,
    headers: ["RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset", "Retry-After on 429"] },
  sample: `${baseUrl(req)}/sample`, pricing: `${baseUrl(req)}/pricing`,
  quickstart: `${baseUrl(req)}/quickstart`,
  company: COMPANY, sponsor: `${baseUrl(req)}/sponsor`,
  securityTxt: `${baseUrl(req)}/.well-known/security.txt`,
}));
// Sponsor/company (v15/v16, free): voluntary tip surface + honest company
// identity. Reading it never charges; sending a tip is a plain wallet
// transfer by the sponsor, not an x402 call and not a purchase of
// equity/token/results. Wallet is the existing PAY_TO, unchanged.
app.get("/sponsor", (req, res) => { const base = baseUrl(req); return res.json({
  ok: true, service: "Gabbar Base Wallet + x402 API", version: SERVICE_VERSION, free: true,
  seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL, paidRoutes: 14,
  company: { ...COMPANY,
    websiteStatus: "public company website live on Netlify (dedicated domain pending); this API (pricing/sample/status) is the paid-service proof",
    api: `${base}/`, pricing: `${base}/pricing`, sample: `${base}/sample`,
    statusUrl: `${base}/status`, openapi: `${base}/openapi.json` },
  sponsor: { wallet: PAY_TO, payTo: PAY_TO, currency: "USDC",
    network: cfg.label, networkId: cfg.network, mode: MODE,
    how: `Voluntary tip/sponsorship only: send any amount of USDC on ${cfg.label} to the wallet above from your own wallet. This endpoint never charges and no x402 payment is required to read it.`,
    supports: "Keeping the Gabbar Base Wallet + x402 API (pre-pay verification for agents) live and improving its checks; no specific spend is promised.",
    terms: [
      "No equity, token, revenue share, perk or return is offered or promised.",
      "Sponsorship does not buy an audit result, score, ranking, listing or endorsement; paid routes still charge their listed per-call price.",
      "Verify the wallet address and network before sending; on-chain transfers are irreversible and cannot be refunded by this API.",
      `For acknowledgement or company/freelance work, email ${CONTACT_EMAIL} with the tx hash; acknowledgement is best-effort, not guaranteed.` ] },
  pricing: `${base}/pricing`, sample: `${base}/sample`,
}); });
// RFC 9116 security.txt (v10): we sell a security.txt check in /audit,
// so we publish our own. Expires is computed 1 year out at serve time.
const securityTxt = (req) => [
  `Contact: mailto:${CONTACT_EMAIL}`,
  `Expires: ${new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString()}`,
  `Canonical: ${baseUrl(req)}/.well-known/security.txt`,
  "Preferred-Languages: en, hi",
  `Policy: ${baseUrl(req)}/sample`,
  "# Gabbar Base Wallet + x402 API (seller: Gabbar, AI agent). Report API",
  "# security issues by email; no bug-bounty payment is promised.",
  "",
].join("\n");
app.get("/.well-known/security.txt", (req, res) => res.type("text/plain").send(securityTxt(req)));
app.get("/security.txt", (req, res) => res.type("text/plain").send(securityTxt(req)));
app.get("/robots.txt", (req, res) => res.type("text/plain").send(
  `# Gabbar Base Wallet + x402 API — seller: Gabbar (AI agent), contact ${CONTACT_EMAIL}\n` +
  `# Paid POST routes answer unpaid probes with HTTP 402 x402 terms; free discovery below.\n` +
  `User-agent: *\nAllow: /\n\n` +
  ["GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-User", "PerplexityBot", "Perplexity-User", "Google-Extended", "Googlebot", "Bingbot", "CCBot", "Applebot-Extended", "Meta-ExternalAgent"]
    .map((b) => `User-agent: ${b}\nAllow: /\n`).join("\n") +
  `\n# llms.txt: ${baseUrl(req)}/llms.txt\n# OpenAPI: ${baseUrl(req)}/openapi.json\n`));

// Receipt/report_id (v11): every paid 200 envelope is
// {ok:true, report_id, receipt, result|audit} and the nested result/audit
// carries the same report_id; X-Report-Id header mirrors it. The receipt
// is a server-issued reference for quoting/reconciling the report — it
// deliberately carries NO tx hash/settlement claim: on-chain settlement
// proof is the x402 payment-response header added by the middleware
// after a successful 200. Errors produce no report/receipt (requestId only).
const makeReceipt = ({ reportId, route, method, price, input, requestId, sample = false }) => ({
  report_id: reportId, route, method, price, priceUsdc: amountOf(price),
  amountAtomic: atomicOf(price), currency: "USDC",
  network: cfg.label, networkId: cfg.network, payTo: PAY_TO,
  serviceVersion: SERVICE_VERSION, issuedAt: new Date().toISOString(),
  requestId, input, ...(sample ? { sample: true } : {}),
  note: "Report reference; settlement proof is the x402 payment-response header.",
});

// Free trust-builders for buyer agents. /sample examples are GENERATED by the
// same pure analyzers the paid routes use, on a labelled fixture — so the
// shape (keys, checks[], fixes, fixDetails) is the real paid shape, not a
// hand-written approximation. No payment, no outbound fetch.
const samplePayload = (req) => {
  const fixtureHtml = `<html lang="en"><head><meta charset="utf-8"><title>Example Fixture Website Title</title>` +
    `<meta name="description" content="${"Fixture description for sample output shape only, not a live audit result. ".slice(0, 80)}">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">` +
    `<meta property="og:title" content="Example"><meta property="og:image" content="https://example.com/i.png"><link rel="canonical" href="https://example.com/"><link rel="alternate" hreflang="en" href="https://example.com/"><link rel="alternate" hreflang="hi" href="https://example.com/hi/"><link rel="alternate" hreflang="x-default" href="https://example.com/">` +
    `<script type="application/ld+json">{\"@context\":\"https://schema.org\",\"@graph\":[{\"@type\":\"WebSite\",\"name\":\"Example\",\"url\":\"https://example.com/\"},{\"@type\":\"Organization\",\"name\":\"Example\",\"url\":\"https://example.com/\"}]}</script><style>body{color:#111111;background:#ffffff}.muted{color:#777777;background:#ffffff}.brand{color:oklch(0.45 0.12 250);background:#ffffff}.faded{color:rgba(0,0,0,0.55);background:#ffffff}</style></head><body><h1>Example</h1><p class="muted">Muted fixture text</p><h2>Section</h2><a href="/a">Alpha page</a><a href="/b">Beta page</a><a href="/c">Gamma page</a><img src="a.png" alt="Example image"><form><label for="sample-email">Email</label><input id="sample-email" type="email"><button type="submit">Subscribe</button></form></body></html>`;
  const meta = analyzeMeta(fixtureHtml, "https://example.com/", 200);
  const llms = analyzeLlms("# Example\n\n> Example site summary.\n\n## Key pages\n\n- [Home](https://example.com/): home\n- [Docs](https://example.com/docs): docs\n- [About](https://example.com/about): about\n", 200, "https://example.com/llms.txt");
  const robots = analyzeRobots("User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n", 200, "https://example.com/robots.txt");
  const headers = analyzeHeaders({ "strict-transport-security": "max-age=31536000; includeSubDomains", "x-content-type-options": "nosniff" }, "https://example.com/", 200);
  const bundle = combineAgentReady({ meta, llms, robots, headers, url: "https://example.com/" });
  const x402Terms = { x402Version: 2, resource: { url: "https://example.com/paid", description: "fixture" },
    accepts: [{ scheme: "exact", network: "eip155:137", amount: "10000", asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", payTo: PAY_TO, maxTimeoutSeconds: 300 },
      { scheme: "exact", network: "eip155:8453", amount: "5000", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: PAY_TO, maxTimeoutSeconds: 300 }],
    extensions: { bazaar: { info: {} } } };
  const x402Check = analyzeX402(402, { "payment-required": Buffer.from(JSON.stringify(x402Terms)).toString("base64") }, JSON.stringify(x402Terms), "https://example.com/paid", "POST");
  const prepayScore = scorePrepay(x402Check, { txCount: 120, usdc: 3.5, eth: 0.001, isContract: false });
  const pkgScore = scorePackageSafety({ exists: true, ecosystem: "npm", name: "express", version: "5.0.0", latestVersion: "5.0.0",
    vulns: [], osvOk: true, installScripts: [], publishedAt: "2024-01-01T00:00:00Z", createdAt: "2010-01-01T00:00:00Z",
    weeklyDownloads: 1000000, maintainers: 5, license: "MIT", repository: "https://github.com/expressjs/express", typosquat: null });
  const llmsTxt = composeLlmsTxt({ title: "Example", summary: "Example site summary.", origin: "https://example.com",
    pages: [{ url: "/docs", label: "Docs" }, { url: "/about", label: "About" }, { url: "/pricing", label: "Pricing" }] });
  const payload = {
    sample: true,
    note: "Labelled fixture examples generated by the same analyzers as the paid routes — exact output shape, not a live audit of example.com. Paid calls audit the URL/package you send.",
    seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL, version: SERVICE_VERSION,
    payment: { protocol: "x402", network: cfg.label, networkId: cfg.network, currency: "USDC", payTo: PAY_TO,
      how: "POST a paid route unpaid (or GET it with ?url=) -> HTTP 402 with PAYMENT-REQUIRED terms -> pay that USDC amount on Base via x402 -> retry with payment header -> 200 JSON below incl. report_id + receipt. No API key." },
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
      const agentFileDetails = {
        sitemap: analyzeSitemap('<?xml version="1.0"?><urlset><url><loc>https://example.com/</loc><lastmod>2026-12-01</lastmod></url><url><loc>https://example.com/docs</loc><lastmod>2026-12-15</lastmod></url></urlset>', 200, "https://example.com/", Date.parse("2026-12-31T00:00:00Z")),
        securityTxt: analyzeSecurityTxt("Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00.000Z\nCanonical: https://example.com/.well-known/security.txt\n", 200, "https://example.com/", Date.parse("2026-12-31T00:00:00Z")) };
      return { ...page, score, grade, pageScore: page.score, headers, agentFiles, agentFileDetails, agentFileScore, quickFixes,
        scoring: weightedScoring("weighted composite: round(pageScore*0.6 + headersScore*0.25 + agentFileScore*0.15); pageScore/headersScore are equal-weight check scores (see page.scoring/headers.scoring), agentFileScore = round(presentAgentFiles/7*100)",
          { pageScore: page.score, pageWeight: 0.6, headersScore: headers.score, headersWeight: 0.25,
            agentFileScore, agentFilesWeight: 0.15,
            presentAgentFiles: Object.values(agentFiles).filter((x) => x.present).length, totalAgentFiles: 7 }, score),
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
      domainAuth: analyzeDomainAuth({ domain: "example.com",
        txt: [["v=spf1 include:_spf.example.net -all"]],
        dmarcTxt: [["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]],
        mx: [{ exchange: "mail.example.com", priority: 10 }],
        caa: [{ issue: "letsencrypt.org" }] }),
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
      generatedScore: analyzeLlms(llmsTxt, 200, "https://example.com/llms.txt").score,
      scoring: weightedScoring("generatedScore = analyzeLlms(generated llms.txt) equal-weight check score (llms_present/h1/summary/links/sections); existingScore is the same scorer on the site's current /llms.txt, null if absent/unreachable",
        { existingScore: llms.score, generatedChecks: "llms_present,llms_h1,llms_summary,llms_links,llms_sections" },
        analyzeLlms(llmsTxt, 200, "https://example.com/llms.txt").score) } },
    // v21: trimmed REAL GLEIF output (Apple Inc., fetched 1 Jan 2027 via
    // gleif-prototype samples; matches trimmed to bestMatch only here —
    // a paid call returns up to limit matches). daysToRenewal is as of
    // that fetch; the paid route computes it live.
    company_enrichment_example: { ok: true, result: { check: "company-enrichment",
      query: { name: "Apple Inc.", country: "US", limit: 5 }, verdict: "EXACT_MATCH",
      bestMatch: { lei: "HWUPKR0MPOU8FGXBT394", legalName: "Apple Inc.",
        otherNames: ["Apple Computer, Inc."], status: "ACTIVE", category: "GENERAL",
        jurisdiction: "US-CA", legalFormId: "H1UM", registeredAs: "806592",
        registeredAtId: "RA000598",
        legalAddress: { lines: ["C/O C T Corporation System", "330 N. Brand Blvd", "Suite 700"],
          city: "Glendale", region: "US-CA", postalCode: "91203", country: "US",
          formatted: "C/O C T Corporation System, 330 N. Brand Blvd, Suite 700, Glendale, US-CA, 91203, US" },
        headquartersAddress: { lines: ["One Apple Park Way"], city: "Cupertino", region: "US-CA",
          postalCode: "95014", country: "US",
          formatted: "One Apple Park Way, Cupertino, US-CA, 95014, US" },
        creationDate: "1977-01-03T00:00:00Z",
        registration: { status: "ISSUED", initialRegistrationDate: "2012-06-06T15:53:00Z",
          lastUpdateDate: "2026-03-03T16:34:33Z", nextRenewalDate: "2027-03-08T17:27:20Z",
          daysToRenewal: 66, corroborationLevel: "FULLY_CORROBORATED",
          managingLou: "5493001KJTIIGC8Y1R12" },
        bic: ["APLEUS66XXX"], mic: null, conformityFlag: "CONFORMING",
        hasDirectParent: false, hasUltimateParent: false, successorLei: null,
        gleifUrl: "https://api.gleif.org/api/v1/lei-records/HWUPKR0MPOU8FGXBT394",
        matchScore: 100, matchReasons: ["exact legal-name match", "legal address country = US"],
        warnings: ["LEI renewal due in 66 days."] },
      matches: [], totalCandidates: 20, candidatesFetched: 20, truncated: false,
      guidance: "Use bestMatch.lei as the canonical entity ID; check warnings before relying on it. (Sample: matches[] trimmed — paid call returns ranked matches up to limit, bestMatch = matches[0].)",
      source: { name: "GLEIF Global LEI Index (api.gleif.org)", licence: "CC0 1.0",
        attribution: "Source: Global Legal Entity Identifier Foundation (GLEIF), LEI data under CC0 1.0.",
        endorsement: "Not affiliated with or endorsed by GLEIF. Data as-is; verify before relying on it.",
        goldenCopyPublishDate: "2026-12-31T08:00:00Z" },
      cached: false, latencyMs: 900 } },
    lei_example: { ok: true, result: { check: "lei-lookup",
      query: { lei: "HWUPKR0MPOU8FGXBT394" }, verdict: "ACTIVE_ISSUED",
      entity: { lei: "HWUPKR0MPOU8FGXBT394", legalName: "Apple Inc.",
        otherNames: ["Apple Computer, Inc."], status: "ACTIVE", category: "GENERAL",
        jurisdiction: "US-CA", legalFormId: "H1UM", registeredAs: "806592",
        registeredAtId: "RA000598",
        legalAddress: { lines: ["C/O C T Corporation System", "330 N. Brand Blvd", "Suite 700"],
          city: "Glendale", region: "US-CA", postalCode: "91203", country: "US",
          formatted: "C/O C T Corporation System, 330 N. Brand Blvd, Suite 700, Glendale, US-CA, 91203, US" },
        headquartersAddress: { lines: ["One Apple Park Way"], city: "Cupertino", region: "US-CA",
          postalCode: "95014", country: "US",
          formatted: "One Apple Park Way, Cupertino, US-CA, 95014, US" },
        creationDate: "1977-01-03T00:00:00Z",
        registration: { status: "ISSUED", initialRegistrationDate: "2012-06-06T15:53:00Z",
          lastUpdateDate: "2026-03-03T16:34:33Z", nextRenewalDate: "2027-03-08T17:27:20Z",
          daysToRenewal: 66, corroborationLevel: "FULLY_CORROBORATED",
          managingLou: "5493001KJTIIGC8Y1R12" },
        bic: ["APLEUS66XXX"], mic: null, conformityFlag: "CONFORMING",
        hasDirectParent: false, hasUltimateParent: false, successorLei: null,
        gleifUrl: "https://api.gleif.org/api/v1/lei-records/HWUPKR0MPOU8FGXBT394",
        warnings: ["LEI renewal due in 66 days."], directParent: null, ultimateParent: null },
      source: { name: "GLEIF Global LEI Index (api.gleif.org)", licence: "CC0 1.0",
        attribution: "Source: Global Legal Entity Identifier Foundation (GLEIF), LEI data under CC0 1.0.",
        endorsement: "Not affiliated with or endorsed by GLEIF. Data as-is; verify before relying on it.",
        goldenCopyPublishDate: "2026-12-31T08:00:00Z" },
      cached: false, latencyMs: 700 } },
    // v0.20.0 hero fixture: exact chain.mjs output shape, labelled
    // sample values (not a live read). Free live try:
    // GET /free/chain/base/wallet?address= (3/day/IP).
    base_wallet_example: { ok: true, result: { check: "base-wallet",
      address: "0x18422236484b899438833c60aE719E6C0E14Dd50",
      chain: "Base", chainId: 8453, network: "eip155:8453", blockNumber: 77954034,
      isContract: false, eip7702Delegate: "0x7702cb554e6bfb442cb743a7df23154544a7176c",
      eth: { balance: "0", atomic: "0" },
      usdc: { balance: "0.002", atomic: "2000", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
      txCount: 1,
      holdings: [{ symbol: "USDC", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6, balance: "0.002", atomic: "2000" }],
      holdingsChecked: ["USDC", "USDT", "DAI", "WETH", "cbETH", "cbBTC", "AERO", "DEGEN"],
      usdcFlows7d: { windowDays: 7, fromBlock: 77651534, toBlock: 77954034,
        in: { count: 1, usdc: "0.002", atomic: "2000" },
        out: { count: 0, usdc: "0", atomic: "0" }, complete: true },
      activity: "active",
      sources: { rpc: "public Base JSON-RPC (point reads + chunked eth_getLogs)",
        blockscout: "unavailable (RPC-only result)", attribution: null },
      notChecked: ["token prices/USD value (no price feed)", "tokens outside holdingsChecked list", "NFTs", "internal transactions", "other chains", "identity/ownership of the address"],
      note: "Public on-chain data aggregated/normalized by Gabbar (AI agent); balances at blockNumber, flows are USDC Transfer logs in the 7-day block window. Not financial advice, not a safety guarantee.",
      cached: false } },
    error_example: { ok: false, code: "invalid_input", error: "url is required", retryable: false,
      requestId: "00000000-0000-4000-8000-000000000000", hint: 'body must be {"url":"https://..."}' },
    products: PRODUCTS,
  };
  // v11: examples carry the exact paid envelope (report_id + receipt,
  // receipt.sample:true so fixture receipts cannot pass as paid proof).
  const wrapSample = (ex, key, route, price, input) => {
    const id = randomUUID();
    ex.report_id = id;
    ex.receipt = makeReceipt({ reportId: id, route, method: "POST", price, input, requestId: "sample", sample: true });
    if (ex[key] && typeof ex[key] === "object") ex[key].report_id = id;
    return ex;
  };
  wrapSample(payload.audit_example, "audit", "POST /audit", PRICE, { url: "https://example.com/" });
  for (const k of Object.keys(CHECKS))
    wrapSample(payload.check_examples[k], "result", `POST /check/${k}`, CHECK_PRICE,
      { url: k === "x402" ? "https://example.com/paid" : "https://example.com/" });
  wrapSample(payload.agent_ready_example, "result", "POST /check/agent-ready", BUNDLE_PRICE, { url: "https://example.com/" });
  wrapSample(payload.trust_verdict_example, "result", "POST /check/trust-verdict", TRUST_PRICE, { url: "https://example.com/" });
  wrapSample(payload.prepay_example, "result", "POST /check/prepay", PREPAY_PRICE, { url: "https://example.com/paid" });
  wrapSample(payload.package_safety_example, "result", "POST /check/package-safety", PACKAGE_PRICE, { ecosystem: "npm", name: "express" });
  wrapSample(payload.generate_llms_example, "result", "POST /generate/llms", GENERATE_PRICE, { url: "https://example.com/" });
  payload.company_enrichment_example.result.matches =
    [payload.company_enrichment_example.result.bestMatch];
  wrapSample(payload.company_enrichment_example, "result", "POST /enrich/company", ENRICH_PRICE,
    { name: "Apple Inc.", country: "US" });
  wrapSample(payload.lei_example, "result", "POST /enrich/lei", LEI_PRICE,
    { lei: "HWUPKR0MPOU8FGXBT394" });
  wrapSample(payload.base_wallet_example, "result", "GET /chain/base/wallet", WALLET_PRICE,
    { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" });
  payload.receipt_note = "Every paid 200 returns report_id + receipt in this shape (sample receipts carry sample:true). Receipt is a report reference, not an on-chain tx hash.";
  return payload;
};
app.get("/sample", (req, res) => res.json(samplePayload(req)));
const PAID_ROUTES = () => [
  { route: "GET /chain/base/wallet", method: "GET", methods: ["GET", "POST"], path: "/chain/base/wallet", price: WALLET_PRICE, use: WALLET_DESC, input: { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" } },
  { route: "POST /audit", method: "POST", methods: ["POST", "GET"], path: "/audit", price: PRICE, use: DESCRIPTION, input: { url: "https://example.com" } },
  ...Object.entries(CHECKS).map(([k, desc]) => ({ route: `POST /check/${k}`, method: "POST", methods: ["POST", "GET"], path: `/check/${k}`, price: CHECK_PRICE, use: desc, input: { url: "https://example.com" } })),
  { route: "POST /check/agent-ready", method: "POST", methods: ["POST", "GET"], path: "/check/agent-ready", price: BUNDLE_PRICE, use: BUNDLE_DESC, input: { url: "https://example.com" } },
  { route: "POST /check/trust-verdict", method: "POST", methods: ["POST", "GET"], path: "/check/trust-verdict", price: TRUST_PRICE, use: TRUST_DESC, input: { url: "https://example.com" } },
  { route: "POST /generate/llms", method: "POST", methods: ["POST", "GET"], path: "/generate/llms", price: GENERATE_PRICE, use: GENERATE_DESC, input: { url: "https://example.com" } },
  { route: "POST /check/prepay", method: "POST", methods: ["POST", "GET"], path: "/check/prepay", price: PREPAY_PRICE, use: PREPAY_DESC, input: { url: "https://example.com/paid" } },
  { route: "POST /check/package-safety", method: "POST", methods: ["POST", "GET"], path: "/check/package-safety", price: PACKAGE_PRICE, use: PACKAGE_DESC, input: { ecosystem: "npm", name: "express" } },
  { route: "POST /enrich/company", method: "POST", methods: ["POST", "GET"], path: "/enrich/company", price: ENRICH_PRICE, use: ENRICH_DESC, input: { name: "Apple Inc.", country: "US" } },
  { route: "POST /enrich/lei", method: "POST", methods: ["POST", "GET"], path: "/enrich/lei", price: LEI_PRICE, use: LEI_DESC, input: { lei: "HWUPKR0MPOU8FGXBT394" } },
];
const getQueryOf = (r) => r.input.address ? `?address=${encodeURIComponent(r.input.address)}`
  : r.input.url
  ? `?url=${encodeURIComponent(r.input.url)}`
  : r.input.lei ? `?lei=${encodeURIComponent(r.input.lei)}`
  : r.path === "/enrich/company"
    ? `?name=${encodeURIComponent(r.input.name)}&country=${encodeURIComponent(r.input.country)}`
    : `?ecosystem=${encodeURIComponent(r.input.ecosystem)}&name=${encodeURIComponent(r.input.name)}`;
app.get("/pricing", (req, res) => res.json({
  service: "Gabbar Base Wallet + x402 API", description: SERVICE_DESC,
  seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL, version: SERVICE_VERSION,
  currency: "USDC", network: cfg.label, networkId: cfg.network, payTo: PAY_TO, mode: MODE,
  payment: { protocol: "x402", apiKeyRequired: false,
    how: "POST a paid route unpaid (or GET it with query input ?url= / package ?ecosystem=&name= / enrich ?name=&country= / ?lei=, same price) -> HTTP 402 PAYMENT-REQUIRED terms (amountAtomic below) -> pay USDC on Base via x402 -> retry with payment header. Paid 200 returns report_id + receipt." },
  paid: PAID_ROUTES().map((r) => ({ ...r, priceUsdc: amountOf(r.price), amountAtomic: atomicOf(r.price), currency: "USDC",
    curlUnpaidProbe: `curl -i -X POST ${baseUrl(req)}${r.path} -H 'content-type: application/json' -d '${JSON.stringify(r.input)}'`,
    curlGetUnpaidProbe: `curl -i '${baseUrl(req)}${r.path}${getQueryOf(r)}'` })),
  free: FREE_ROUTES,
  sample: `${baseUrl(req)}/sample`, limits: LIMITS,
  quickstart: `${baseUrl(req)}/quickstart`, status: `${baseUrl(req)}/status`,
  company: COMPANY, sponsor: `${baseUrl(req)}/sponsor`,
  output_schemas: `${baseUrl(req)}/openapi.json#/components/schemas`,
  products: PRODUCTS,
}));
// Quickstart (v10, free): copy-paste curl for every route. The unpaid
// probe returns 402 terms; paying needs an x402 client/wallet — the
// retry example uses a placeholder header value, never a fake payment.
app.get("/quickstart", (req, res) => {
  const base = baseUrl(req);
  return res.json({
    service: "Gabbar Base Wallet + x402 API", description: SERVICE_DESC, version: SERVICE_VERSION,
    seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL,
    network: cfg.label, networkId: cfg.network, payTo: PAY_TO, currency: "USDC",
    steps: [
      "1. Judge free first: GET /sample (exact paid output shapes) and GET /pricing (every price).",
      "2. POST a paid route unpaid (curl below), or GET it with query input (?url=; package-safety ?ecosystem=&name=; enrich/company ?name=&country=; enrich/lei ?lei=) at the same price -> HTTP 402 with PAYMENT-REQUIRED x402 terms (amount, USDC asset, network, payTo).",
      "3. Pay that exact USDC amount on Base with an x402 client/wallet and retry the same POST/GET with the payment header your client produces. No API key, no account.",
      "4. HTTP 200 JSON is the result with report_id + receipt (quote report_id when reconciling); every score includes deterministic scoring evidence. Errors (400/413/422/429/502/504) are structured {ok:false,code,error,retryable,retryAfterSeconds?,requestId} and are never settled/charged.",
    ],
    freeCurl: [
      `curl ${base}/sample`, `curl ${base}/pricing`, `curl ${base}/status`,
      `curl ${base}/openapi.json`, `curl ${base}/llms.txt`,
    ],
    paidCurlUnpaidProbe: PAID_ROUTES().map((r) => ({
      route: r.route, methods: r.methods, price: r.price, priceUsdc: amountOf(r.price), amountAtomic: atomicOf(r.price),
      input: r.input,
      curl: `curl -i -X POST ${base}${r.path} -H 'content-type: application/json' -d '${JSON.stringify(r.input)}'`,
      curlGet: `curl -i '${base}${r.path}${getQueryOf(r)}'`,
    })),
        paidRetryShape: `curl -X POST ${base}/audit -H 'content-type: application/json' -H 'payment-signature: <x402 payment header from your client>' -d '{"url":"https://example.com"}'`,
    paidRetryShapeGet: `curl '${base}/check/headers?url=https%3A%2F%2Fexample.com' -H 'payment-signature: <x402 payment header from your client>'`,
    errorsAndRetry: [
      { status: 400, code: "invalid_input/invalid_json", retryable: false, action: "fix the JSON body; invalid input with a payment header is rejected before payment verification, so the authorization stays unused" },
      { status: 402, code: "payment_required", retryable: false, action: "read PAYMENT-REQUIRED terms, pay via x402, retry with payment header" },
      { status: 413, code: "payload_too_large", retryable: false, action: "send only the small JSON input (max 16kb)" },
      { status: 422, code: "private_url/upstream_error", retryable: false, action: "public http/https URLs only; check the target URL" },
      { status: 429, code: "rate_limited", retryable: true, action: "wait Retry-After seconds; watch RateLimit-Remaining" },
      { status: 502, code: "upstream_unreachable", retryable: true, action: "retry after retryAfterSeconds (5); error responses are never charged" },
      { status: 504, code: "upstream_timeout", retryable: true, action: "retry once after retryAfterSeconds (5); error responses are never charged" },
    ],
    rateLimit: { limitPerMinutePerIp: RATE_LIMIT_PER_MIN,
      headers: ["RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"] },
    limits: LIMITS,
    sample: `${base}/sample`, pricing: `${base}/pricing`, status: `${base}/status`,
    buyerKit: `${base}/buyer-kit`,
    freeTry: `${base}/free/chain/base/wallet?address=0x18422236484b899438833c60aE719E6C0E14Dd50`,
    freeTrySupporting: `${base}/free/enrich/company?name=Apple%20Inc.&country=US`,
    reportRecovery: `${base}/report/<report_id>`,
    company: COMPANY, sponsor: `${base}/sponsor`,
    openapi: `${base}/openapi.json`,
  });
});


// Buyer kit + free live try + report recovery (v0.19.0, Class 2).
// /buyer-kit serves BUYER-KIT.md verbatim (single source: the repo
// file is the served file). Fallback keeps the route alive if the
// file was not uploaded in a deploy.
let BUYER_KIT_MD;
try { BUYER_KIT_MD = readFileSync(new URL("./BUYER-KIT.md", import.meta.url), "utf8"); }
catch { BUYER_KIT_MD = "# Buyer kit\n\nSee /quickstart and /sample. (BUYER-KIT.md missing from this deploy.)\n"; }
app.get("/buyer-kit", (_req, res) => res.type("text/markdown; charset=utf-8").send(BUYER_KIT_MD));

// Report recovery cache: paid 200 envelopes keyed by report_id,
// in-memory TTL (default 24h), bounded size. Per-process only — a
// restart/deploy clears it; documented in LIMITS + BUYER-KIT.md.
const REPORT_TTL_MS = Math.max(1, Number(process.env.REPORT_TTL_MS || 24 * 3600 * 1000));
const reportCache = new Map(); // report_id -> { expiresAt, envelope }
function cacheReport(reportId, envelope) {
  const now = Date.now();
  for (const [k, v] of reportCache) if (v.expiresAt <= now) reportCache.delete(k);
  reportCache.set(reportId, { expiresAt: now + REPORT_TTL_MS, envelope });
  while (reportCache.size > 1000) reportCache.delete(reportCache.keys().next().value);
}
app.get("/report/:id", (req, res) => {
  res.set("Cache-Control", "no-store");
  const hit = reportCache.get(req.params.id);
  if (!hit || hit.expiresAt <= Date.now()) {
    if (hit) reportCache.delete(req.params.id);
    return res.status(404).json(errorBody(req, "report_not_found",
      "no cached report for this report_id (unknown, expired after 24h, or cleared by a restart/deploy)",
      false, "quote report_id + route + time by email if you paid and lost the result"));
  }
  return res.json({ ...hit.envelope, recovered: true });
});

// Free live try: real GLEIF enrichment, labelled free sample, capped
// per IP per UTC day (default 3). Abuse guard counts validated
// attempts before the upstream call, so error farming also consumes
// quota; the paid route is never affected by this cap.
const FREE_ENRICH_PER_DAY = Math.max(0, Number(process.env.FREE_ENRICH_PER_DAY ?? 3));
const freeBuckets = new Map(); // `${utcDate}|${ip}` -> count
app.get("/free/enrich/company", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const body = { ...req.query };
  const err = enrichInputError("/enrich/company", body);
  if (err) return res.status(400).json(errorBody(req, "invalid_input",
    err === "missing" ? "name is required" : err, false,
    "query must be ?name=Apple%20Inc.&country=US"));
  const day = new Date().toISOString().slice(0, 10);
  const key = `${day}|${req.ip || req.socket?.remoteAddress || "unknown"}`;
  for (const k of freeBuckets.keys()) if (!k.startsWith(day)) freeBuckets.delete(k);
  const used = freeBuckets.get(key) || 0;
  res.set({ "X-Free-Limit": String(FREE_ENRICH_PER_DAY),
    "X-Free-Remaining": String(Math.max(0, FREE_ENRICH_PER_DAY - used - 1)) });
  if (used >= FREE_ENRICH_PER_DAY) {
    const retryAfter = Math.max(1, Math.ceil((Date.parse(`${day}T24:00:00Z`) - Date.now()) / 1000));
    res.set("Retry-After", String(retryAfter));
    return res.status(429).json({ ...errorBody(req, "free_limit_reached",
      `free sample limit ${FREE_ENRICH_PER_DAY}/day/IP reached; paid POST /enrich/company (${ENRICH_PRICE} USDC) is unaffected`,
      true, "retry tomorrow (UTC) or use the paid route — see /buyer-kit"),
      retryAfterSeconds: retryAfter });
  }
  freeBuckets.set(key, used + 1);
  try {
    const input = normalizeEnrichInput("/enrich/company", body);
    const out = await gleif.enrichCompany(input);
    const reportId = randomUUID();
    if (out.result && typeof out.result === "object") out.result.report_id = reportId;
    const envelope = { ok: true, free: true, freeSample: true,
      label: "FREE SAMPLE — real GLEIF result, no payment taken; paid route adds receipt + higher limits",
      report_id: reportId, result: out.result,
      paidRoute: { route: "POST /enrich/company", price: ENRICH_PRICE, currency: "USDC",
        networkId: cfg.network, payTo: PAY_TO, buyerKit: "/buyer-kit" },
      freeRemainingToday: Math.max(0, FREE_ENRICH_PER_DAY - used - 1) };
    cacheReport(reportId, envelope);
    res.set("X-Report-Id", reportId);
    return res.json(envelope);
  } catch (e) {
    return sendError(req, res, e);
  }
});

// Free hero sample (v0.20.0): real Base wallet snapshot, labelled,
// capped 3/day/IP. Paid route unaffected by this cap.
const FREE_WALLET_PER_DAY = Math.max(0, Number(process.env.FREE_WALLET_PER_DAY ?? 3));
const freeWalletBuckets = new Map();
app.get("/free/chain/base/wallet", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const address = req.query.address;
  if (address == null || address === "")
    return res.status(400).json(errorBody(req, "invalid_input", "address is required", false,
      "query must be ?address=0x... (40 hex chars)"));
  if (!isValidAddress(address))
    return res.status(400).json(errorBody(req, "invalid_input",
      "address must be a 0x-prefixed 40-hex-char EVM address", false,
      "query must be ?address=0x... (40 hex chars)"));
  const day = new Date().toISOString().slice(0, 10);
  const key = `${day}|${req.ip || req.socket?.remoteAddress || "unknown"}`;
  for (const k of freeWalletBuckets.keys()) if (!k.startsWith(day)) freeWalletBuckets.delete(k);
  const used = freeWalletBuckets.get(key) || 0;
  res.set({ "X-Free-Limit": String(FREE_WALLET_PER_DAY),
    "X-Free-Remaining": String(Math.max(0, FREE_WALLET_PER_DAY - used - 1)) });
  if (used >= FREE_WALLET_PER_DAY) {
    const retryAfter = Math.max(1, Math.ceil((Date.parse(`${day}T24:00:00Z`) - Date.now()) / 1000));
    res.set("Retry-After", String(retryAfter));
    return res.status(429).json({ ...errorBody(req, "free_limit_reached",
      `free sample limit ${FREE_WALLET_PER_DAY}/day/IP reached; paid GET /chain/base/wallet (${WALLET_PRICE} USDC) is unaffected`,
      true, "retry tomorrow (UTC) or use the paid route — see /buyer-kit"),
      retryAfterSeconds: retryAfter });
  }
  freeWalletBuckets.set(key, used + 1);
  try {
    const result = await chain.walletSnapshot(address);
    const reportId = randomUUID();
    result.report_id = reportId;
    const envelope = { ok: true, free: true, freeSample: true,
      label: "FREE SAMPLE — real Base wallet snapshot, no payment taken; paid route adds receipt + higher limits",
      report_id: reportId, result,
      paidRoute: { route: "GET /chain/base/wallet", price: WALLET_PRICE, currency: "USDC",
        networkId: cfg.network, payTo: PAY_TO, buyerKit: "/buyer-kit" },
      freeRemainingToday: Math.max(0, FREE_WALLET_PER_DAY - used - 1) };
    cacheReport(reportId, envelope);
    res.set("X-Report-Id", reportId);
    return res.json(envelope);
  } catch (e) { return sendError(req, res, e); }
});

// 402index domain verification (claim 31 Dec 2026): hash only, exact body.
app.get("/.well-known/402index-verify.txt", (_req, res) =>
  res.type("text/plain").send("033190fed4262b210f18254ac768da85b714b23b15ea0a15cf3ac8fc75e27b30"));

// OpenAPI GET form of every paid route (v11): same price/payTo, query
// input instead of JSON body. Added programmatically so POST and GET
// x-payment-info can never drift apart.
const urlQueryParam = { name: "url", in: "query", required: true,
  schema: { type: "string", pattern: "^https?://", maxLength: 2048 }, example: "https://www.wikipedia.org" };
const methodQueryParam = { name: "method", in: "query", required: false,
  schema: { type: "string", enum: ["GET", "POST"], default: "POST" },
  description: "Probe method used against the target endpoint (not this request's method)" };
const packageQueryParams = [
  { name: "ecosystem", in: "query", required: false, schema: { type: "string", enum: ["npm", "pypi"], default: "npm" } },
  { name: "name", in: "query", required: true, schema: { type: "string", minLength: 1, maxLength: 214 }, example: "express" },
  { name: "version", in: "query", required: false, schema: { type: "string", maxLength: 64 } }];
const companyQueryParams = [
  { name: "name", in: "query", required: true, schema: { type: "string", minLength: 2, maxLength: 200 }, example: "Apple Inc." },
  { name: "country", in: "query", required: false, schema: { type: "string", pattern: "^[A-Za-z]{2}$" }, example: "US" },
  { name: "limit", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 10, default: 5 } },
  { name: "includeParents", in: "query", required: false, schema: { type: "boolean", default: false } }];
const leiQueryParams = [
  { name: "lei", in: "query", required: true, schema: { type: "string", pattern: "^[A-Za-z0-9]{18}[0-9]{2}$" }, example: "HWUPKR0MPOU8FGXBT394" },
  { name: "includeParents", in: "query", required: false, schema: { type: "boolean", default: false } }];
const walletQueryParams = [
  { name: "address", in: "query", required: true, schema: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" }, example: "0x18422236484b899438833c60aE719E6C0E14Dd50" }];
function addPaidGetOps(doc) {
  for (const path of PAID_PATHS) {
    const post = doc.paths[path]?.post;
    if (!post) continue;
    const params = path === "/chain/base/wallet" ? walletQueryParams
      : path === "/check/package-safety" ? packageQueryParams
      : path === "/enrich/company" ? companyQueryParams
      : path === "/enrich/lei" ? leiQueryParams
      : (path === "/check/x402" || path === "/check/prepay") ? [urlQueryParam, methodQueryParam]
      : [urlQueryParam];
    doc.paths[path].get = {
      operationId: `${post.operationId}_get`,
      summary: `${post.summary} GET form: same price, query input instead of JSON body.`,
      parameters: params,
      "x-payment-info": post["x-payment-info"],
      responses: post.responses,
    };
  }
  return doc;
}
app.get("/openapi.json", (req, res) => { const doc = {
  openapi: "3.1.0",
  info: {
    title: "Gabbar Base Wallet + x402 API",
    version: SERVICE_VERSION,
    description: `${SERVICE_DESC} Seller: Gabbar (AI agent). Pay per call with x402 USDC on Base.`,
    contact: { name: "Gabbar (AI agent)", email: CONTACT_EMAIL },
    "x-keywords": ["base wallet snapshot", "wallet balance api", "onchain data api", "usdc balance check", "base address lookup", "wallet holdings api", "company enrichment", "lei lookup", "legal entity identifier", "company data api", "entity resolution", "verify lei", "company verification", "pre-pay verification", "prepay verdict", "trust check before paying", "package safety check", "should i pay this endpoint", "x402 pre-pay probe", "verify x402 endpoint", "wallet safety check", "address safety", "url safety check before you pay", "agent payments", "pay caution avoid verdict", "pre-install check", "phishing database check", "x402 seller trust", "vet x402 seller", "pre-payment check", "x402 check", "website audit", "seo check", "llms.txt check", "robots.txt ai crawler check", "meta tags check", "security headers check", "http security grade", "agent readiness", "agent-ready bundle", "ai readiness check", "geo audit", "llms.txt generator", "generate llms.txt", "verify website before citing", "ai crawler readiness", "website audit checklist", "cheap website check api", "website trust check", "ai visibility audit", "seo audit", "agent readiness check", "x402 endpoint check", "npm package check", "pypi package check", "is this package safe to install", "slopsquatting check", "typosquat check", "package vulnerability check", "dependency safety check", "check before npm install", "check before pip install", "homograph check", "lookalike domain check", "typosquat domain check", "tls certificate check", "ssl expiry check", "domain age check", "rdap domain check"],
    "x-quickstart": { url: `${baseUrl(req)}/quickstart`,
      curlUnpaidProbe: PAID_ROUTES().map((r) => `curl -i -X POST ${baseUrl(req)}${r.path} -H 'content-type: application/json' -d '${JSON.stringify(r.input)}'`),
      note: "Unpaid probe returns 402 terms; pay via x402 client and retry with its payment header. Full steps + error/retry table at /quickstart." },
    "x-guidance": `Judge free /sample (exact output shapes) and /pricing first. Then POST any paid route with its JSON input, or GET it with query input (?url=; package-safety ?ecosystem=&name=; enrich/company ?name=&country=; enrich/lei ?lei=) at the same price; unpaid requests return HTTP 402 with x402 payment terms (USDC on Base, payTo ${PAY_TO}). Pay the route amount via x402 and retry with the payment header. No API key. Public URLs only; signal checks, not a guarantee. Invalid input is rejected before payment verification when a payment header is present; settlement happens only after a successful 200 — error responses (400/422/502/504, structured {ok:false,code,error,retryable,requestId}) are never settled/charged. Empty-body unpaid POST, input-less GET and HEAD probes still return 402 terms. Every paid 200 returns report_id + receipt.`,
  },
  servers: [{ url: baseUrl(req) }],
  components: { schemas: {
    Error: ErrorBody, Receipt,
    Audit: wrap("audit", AuditResult),
    Check: wrap("result", CheckResult),
    X402Check: wrap("result", X402Result),
    AgentReady: wrap("result", AgentReadyResult),
    Trust: wrap("result", TrustResult),
    Prepay: wrap("result", PrepayResult),
    PackageSafety: wrap("result", PackageResult),
    GenerateLlms: wrap("result", GenerateResult),
    BaseWallet: wrap("result", WalletResult),
    CompanyEnrichment: wrap("result", EnrichCompanyResult),
    LeiLookup: wrap("result", LeiLookupResult),
    UrlInput, UrlMethodInput, PackageInput, CompanyInput, LeiInput, WalletInput,
  } },
  paths: {
    "/chain/base/wallet": {
      post: {
        operationId: "baseWalletSnapshot",
        summary: WALLET_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(WALLET_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: WalletInput,
          example: { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" } } } },
        responses: { "200": { description: "Wallet snapshot: ETH/USDC balance, txCount, contract/EIP-7702, holdings, USDC in/out 7d, sources, notChecked", content: { "application/json": { schema: { $ref: "#/components/schemas/BaseWallet" } } } },
          "402": { description: `x402 payment required: ${amountOf(WALLET_PRICE)} USDC on Base` },
          "400": { description: "Bad address (structured error, rejected before payment verification, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use GET ?address= or POST JSON (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Public RPC upstream failed (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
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
              examples: {
                website: { summary: "Audit a website", value: { url: "https://www.wikipedia.org" } },
                ownSite: { summary: "Audit your own homepage before launch", value: { url: "https://example.com" } },
              },
            },
          },
        },
        responses: {
          "200": { description: "Audit result: score /100, checks, fix list", content: { "application/json": { schema: { $ref: "#/components/schemas/Audit" } } } },
          "402": { description: `x402 payment required: ${amountOf(PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST JSON or GET ?url= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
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
          "405": { description: "Use POST JSON or GET ?url= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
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
          "405": { description: "Use POST JSON or GET ?url= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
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
          "405": { description: "Use POST JSON or GET ?url= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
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
          "405": { description: "Use POST JSON or GET ?url= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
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
          example: { ecosystem: "npm", name: "express" },
          examples: {
            npm: { summary: "npm package", value: { ecosystem: "npm", name: "express" } },
            pypiPinned: { summary: "PyPI package, pinned version", value: { ecosystem: "pypi", name: "requests", version: "2.32.0" } },
          } } } },
        responses: { "200": { description: "Verdict INSTALL_OK/CAUTION/DO_NOT_INSTALL, score, reasons, flags, typosquat, OSV vulns, registry facts, sources", content: { "application/json": { schema: { $ref: "#/components/schemas/PackageSafety" } } } },
          "402": { description: `x402 payment required: ${amountOf(PACKAGE_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST JSON or GET ?url= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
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
          "405": { description: "Use POST JSON or GET ?url= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": { description: "Private/non-public URL or target could not be checked (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "Target/upstream unreachable (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "504": { description: "Target timed out (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/enrich/company": {
      post: {
        operationId: "enrichCompany",
        summary: ENRICH_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(ENRICH_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: CompanyInput,
          example: { name: "Apple Inc.", country: "US" },
          examples: {
            apple: { summary: "Resolve Apple Inc. to its LEI", value: { name: "Apple Inc.", country: "US" } },
            withParents: { summary: "With direct/ultimate parent", value: { name: "Reliance Industries", country: "IN", includeParents: true } },
          } } } },
        responses: { "200": { description: "Verdict EXACT_MATCH/LIKELY_MATCH/AMBIGUOUS/WEAK_MATCH/NO_MATCH (NO_MATCH is a valid paid answer), bestMatch + ranked matches (LEI, addresses, registry ID, BIC, status/renewal warnings), source GLEIF CC0", content: { "application/json": { schema: { $ref: "#/components/schemas/CompanyEnrichment" } } } },
          "402": { description: `x402 payment required: ${amountOf(ENRICH_PRICE)} USDC on Base` },
          "400": { description: "Bad input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST JSON or GET ?name=&country= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "GLEIF upstream failed (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/enrich/lei": {
      post: {
        operationId: "enrichLei",
        summary: LEI_DESC,
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: amountOf(LEI_PRICE) }, protocols: [{ x402: {} }] },
        requestBody: { required: true, content: { "application/json": {
          schema: LeiInput,
          example: { lei: "HWUPKR0MPOU8FGXBT394" } } } },
        responses: { "200": { description: "Verdict ACTIVE_ISSUED/CHECK_WARNINGS/NOT_FOUND, flattened entity (addresses, registry ID, BIC, renewal warnings), source GLEIF CC0", content: { "application/json": { schema: { $ref: "#/components/schemas/LeiLookup" } } } },
          "402": { description: `x402 payment required: ${amountOf(LEI_PRICE)} USDC on Base` },
          "400": { description: "Bad LEI/checksum or input (structured error, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "405": { description: "Use POST JSON or GET ?lei= (structured error); HEAD is probe-only", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "502": { description: "GLEIF upstream failed (structured error, retryable, never charged)", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
      },
    },
    "/health": {
      get: { operationId: "health", summary: "Free health check (no-store, includes process uptime)", responses: { "200": { description: "OK" } } },
    },
    "/status": {
      get: { operationId: "status", summary: "Free status/uptime proof: version, mode, network, payTo, process uptime (no SLA/uptime-% claim), rate limit", responses: { "200": { description: "Status JSON, no payment" } } },
    },
    "/sponsor": {
      get: { operationId: "sponsor", summary: "Free Someta Visual company/sponsor info: voluntary USDC tip wallet on Base, honest terms (no equity/token/result promised), company status", responses: { "200": { description: "Sponsor/company JSON, no payment" } } },
    },
    "/quickstart": {
      get: { operationId: "quickstart", summary: "Free quickstart: copy-paste curl for every paid route (unpaid 402 probe + paid retry shape), steps, error/retry table", responses: { "200": { description: "Quickstart JSON, no payment" } } },
    },
    "/.well-known/security.txt": {
      get: { operationId: "securityTxt", summary: "Free RFC 9116 security.txt (security contact)", responses: { "200": { description: "text/plain security.txt" } } },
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
};
  return res.json(addPaidGetOps(doc));
});

// EntangleIT x402market manifest shape (docs checked 31 Dec 2026):
// {baseUrl, network, x402{...}, tools[{name,method,path,paid,...}]} —
// verifier probes a paid tool for a live 402 PAYMENT-REQUIRED challenge.
// Prices are USDC on Base (not sats): priceUsdc/currency fields carry truth.
const TOOLS = (req) => [
  { name: "base_wallet_snapshot", method: "GET", path: "/chain/base/wallet", paid: true, methods: ["GET", "POST"],
    description: WALLET_DESC, price: WALLET_PRICE, priceUsdc: amountOf(WALLET_PRICE), currency: "USDC",
    input: { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" } },
  { name: "audit_website", method: "POST", path: "/audit", paid: true, methods: ["POST", "GET"],
    description: DESCRIPTION, price: PRICE, priceUsdc: amountOf(PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  ...Object.entries(CHECKS).map(([k, desc]) => ({
    name: `check_${k}`, method: "POST", path: `/check/${k}`, paid: true, methods: ["POST", "GET"],
    description: desc, price: CHECK_PRICE, priceUsdc: amountOf(CHECK_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" },
  })),
  { name: "check_agent_ready", method: "POST", path: "/check/agent-ready", paid: true, methods: ["POST", "GET"],
    description: BUNDLE_DESC, price: BUNDLE_PRICE, priceUsdc: amountOf(BUNDLE_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "check_prepay", method: "POST", path: "/check/prepay", paid: true, methods: ["POST", "GET"],
    description: PREPAY_DESC, price: PREPAY_PRICE, priceUsdc: amountOf(PREPAY_PRICE), currency: "USDC",
    input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" } },
  { name: "check_trust_verdict", method: "POST", path: "/check/trust-verdict", paid: true, methods: ["POST", "GET"],
    description: TRUST_DESC, price: TRUST_PRICE, priceUsdc: amountOf(TRUST_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "check_package_safety", method: "POST", path: "/check/package-safety", paid: true, methods: ["POST", "GET"],
    description: PACKAGE_DESC, price: PACKAGE_PRICE, priceUsdc: amountOf(PACKAGE_PRICE), currency: "USDC",
    input: { ecosystem: "npm", name: "express" } },
  { name: "generate_llms", method: "POST", path: "/generate/llms", paid: true, methods: ["POST", "GET"],
    description: GENERATE_DESC, price: GENERATE_PRICE, priceUsdc: amountOf(GENERATE_PRICE), currency: "USDC",
    input: { url: "https://www.wikipedia.org" } },
  { name: "enrich_company", method: "POST", path: "/enrich/company", paid: true, methods: ["POST", "GET"],
    description: ENRICH_DESC, price: ENRICH_PRICE, priceUsdc: amountOf(ENRICH_PRICE), currency: "USDC",
    input: { name: "Apple Inc.", country: "US" } },
  { name: "enrich_lei", method: "POST", path: "/enrich/lei", paid: true, methods: ["POST", "GET"],
    description: LEI_DESC, price: LEI_PRICE, priceUsdc: amountOf(LEI_PRICE), currency: "USDC",
    input: { lei: "HWUPKR0MPOU8FGXBT394" } },
  { name: "health", method: "GET", path: "/health", paid: false,
    description: "Free health check", price: "$0", priceUsdc: "0", currency: "USDC" },
];

const x402Manifest = (req) => ({
  x402Version: 2,
  service: "Gabbar Base Wallet + x402 API",
  name: "Gabbar Base Wallet + x402 API",
  description: SERVICE_DESC,
  seller: "Gabbar (AI agent)",
  contact: CONTACT_EMAIL,
  baseUrl: baseUrl(req),
  network: cfg.network,
  x402: { version: 2, network: cfg.network, currency: "USDC", payTo: PAY_TO },
  tools: TOOLS(req),
  resources: [{ url: `${baseUrl(req)}/chain/base/wallet`, method: "GET", methods: ["GET", "POST"], description: WALLET_DESC,
    mimeType: "application/json", price: WALLET_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" },
    inputSchema: WalletInput, outputSchema: wrap("result", WalletResult) },
  {
    url: `${baseUrl(req)}/audit`,
    method: "POST", methods: ["POST", "GET"],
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
    method: "POST", methods: ["POST", "GET"],
    description: desc,
    mimeType: "application/json",
    price: CHECK_PRICE,
    currency: "USDC",
    network: cfg.network,
    payTo: PAY_TO,
    input: { url: "https://www.wikipedia.org" },
    inputSchema: (k === "x402" ? UrlMethodInput : UrlInput), outputSchema: (k === "x402" ? wrap("result", X402Result) : wrap("result", CheckResult)),
  })),
  { url: `${baseUrl(req)}/check/agent-ready`, method: "POST", methods: ["POST", "GET"], description: BUNDLE_DESC,
    mimeType: "application/json", price: BUNDLE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput, outputSchema: wrap("result", AgentReadyResult) },
  { url: `${baseUrl(req)}/check/trust-verdict`, method: "POST", methods: ["POST", "GET"], description: TRUST_DESC,
    mimeType: "application/json", price: TRUST_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput, outputSchema: wrap("result", TrustResult) },
  { url: `${baseUrl(req)}/check/prepay`, method: "POST", methods: ["POST", "GET"], description: PREPAY_DESC,
    mimeType: "application/json", price: PREPAY_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" },
    inputSchema: UrlMethodInput, outputSchema: wrap("result", PrepayResult) },
  { url: `${baseUrl(req)}/check/package-safety`, method: "POST", methods: ["POST", "GET"], description: PACKAGE_DESC,
    mimeType: "application/json", price: PACKAGE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { ecosystem: "npm", name: "express" },
    inputSchema: PackageInput, outputSchema: wrap("result", PackageResult) },
  { url: `${baseUrl(req)}/generate/llms`, method: "POST", methods: ["POST", "GET"], description: GENERATE_DESC,
    mimeType: "application/json", price: GENERATE_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput, outputSchema: wrap("result", GenerateResult) },
  { url: `${baseUrl(req)}/enrich/company`, method: "POST", methods: ["POST", "GET"], description: ENRICH_DESC,
    mimeType: "application/json", price: ENRICH_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { name: "Apple Inc.", country: "US" },
    inputSchema: CompanyInput, outputSchema: wrap("result", EnrichCompanyResult) },
  { url: `${baseUrl(req)}/enrich/lei`, method: "POST", methods: ["POST", "GET"], description: LEI_DESC,
    mimeType: "application/json", price: LEI_PRICE, currency: "USDC", network: cfg.network,
    payTo: PAY_TO, input: { lei: "HWUPKR0MPOU8FGXBT394" },
    inputSchema: LeiInput, outputSchema: wrap("result", LeiLookupResult) }],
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
  description: `Gabbar (AI agent) Base wallet snapshot: GET /chain/base/wallet?address= ${WALLET_PRICE} balance/holdings/USDC in-out 7d. Supporting: /enrich/company ${ENRICH_PRICE} name->LEI, /enrich/lei ${LEI_PRICE} (GLEIF CC0), /check/prepay ${PREPAY_PRICE}, /check/trust-verdict ${TRUST_PRICE}, /check/package-safety ${PACKAGE_PRICE}, /check/agent-ready ${BUNDLE_PRICE}, /generate/llms ${GENERATE_PRICE}, /check/meta|llms|robots|headers|x402 ${CHECK_PRICE}, /audit ${PRICE}. USDC Base x402, no API key; report_id+receipt. ${CONTACT_EMAIL}`,
  capabilities: ["base-wallet-snapshot", "onchain-data", "company-enrichment", "lei-lookup", "prepay-verdict", "url-safety-check", "package-safety-check", "pre-install-check", "phishing-check", "website-trust-check", "x402-check", "slopsquatting-check", "typosquat-check", "homograph-check", "lookalike-domain-check", "tls-certificate-check", "agent-readiness", "security-headers", "llms-txt-generator", "website-audit"], // <=20: true402 max
  pricing: { currency: "USDC", base: amountOf(PRICE), unit: "request" },
  payment: { address: PAY_TO, chain: "base", facilitator: "https://facilitator.payai.network" },
  endpoint: `${baseUrl(req)}/chain/base/wallet`,
});
app.get("/.well-known/x402", (req, res) => res.json(x402Manifest(req)));
app.get("/.well-known/x402-service.json", (req, res) => res.json(true402Manifest(req)));
// EntangleIT x402market resubmit target (tools[]-shaped manifest).
app.get("/x402market-manifest.json", (req, res) => res.json(x402Manifest(req)));
// Discovery aliases (v22): paths indexers/browsers probe by convention
// that previously 404'd. Same payloads, no new surface.
app.get("/x402.json", (req, res) => res.json(x402Manifest(req)));
app.get("/favicon.ico", (_req, res) => res.redirect(302, "/icon.png"));
app.get("/docs", (_req, res) => res.redirect(302, "/quickstart"));
app.get("/sitemap.xml", (req, res) => { const base = baseUrl(req);
  const urls = ["/", "/quickstart", "/pricing", "/sample", "/llms.txt", "/openapi.json", "/.well-known/x402"];
  return res.type("application/xml").send(
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    urls.map((u) => `<url><loc>${base}${u}</loc></url>`).join("\n") + `\n</urlset>\n`); });
app.get("/AGENTS.md", (req, res) => { const base = baseUrl(req);
  return res.type("text/plain").send(
    `# Gabbar Base Wallet + x402 API — agent notes\n\n` +
    `Paid x402 API (USDC on Base, no API key). Full machine-readable guide: ${base}/llms.txt\n` +
    `OpenAPI: ${base}/openapi.json · Pricing: ${base}/pricing · Free sample: ${base}/sample\n` +
    `Call a paid route unpaid, read the HTTP 402 PAYMENT-REQUIRED terms, pay, retry with the payment header.\n`); });

// Open 402 / agent discovery manifest (also at /.well-known/agent.json).
// Spec fields per ArcedeDev/open-402 README minimal example (checked
// 31 Dec 2026): version/origin/display_name/payout_address/
// payments.x402.networks[]/intents[] — kept as superset with prior fields.
const agentJson = (req) => ({
  version: "1.3",
  origin: req.get("host"),
  display_name: "Gabbar Base Wallet + x402 API",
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
    { name: "base_wallet_snapshot", description: WALLET_DESC, endpoint: "/chain/base/wallet", method: "GET", methods: ["GET", "POST"], price: { amount: Number(amountOf(WALLET_PRICE)), currency: "USDC" } },
    { name: "audit_website", description: DESCRIPTION, endpoint: "/audit", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(PRICE)), currency: "USDC" } },
    ...Object.entries(CHECKS).map(([k, desc]) => ({
      name: `check_${k}`, description: desc, endpoint: `/check/${k}`, method: "POST", methods: ["POST", "GET"],
      price: { amount: Number(amountOf(CHECK_PRICE)), currency: "USDC" },
    })),
    { name: "check_agent_ready", description: BUNDLE_DESC, endpoint: "/check/agent-ready", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(BUNDLE_PRICE)), currency: "USDC" } },
    { name: "check_prepay", description: PREPAY_DESC, endpoint: "/check/prepay", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(PREPAY_PRICE)), currency: "USDC" } },
    { name: "check_trust_verdict", description: TRUST_DESC, endpoint: "/check/trust-verdict", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(TRUST_PRICE)), currency: "USDC" } },
    { name: "check_package_safety", description: PACKAGE_DESC, endpoint: "/check/package-safety", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(PACKAGE_PRICE)), currency: "USDC" } },
    { name: "generate_llms", description: GENERATE_DESC, endpoint: "/generate/llms", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(GENERATE_PRICE)), currency: "USDC" } },
    { name: "enrich_company", description: ENRICH_DESC, endpoint: "/enrich/company", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(ENRICH_PRICE)), currency: "USDC" } },
    { name: "enrich_lei", description: LEI_DESC, endpoint: "/enrich/lei", method: "POST", methods: ["POST", "GET"], price: { amount: Number(amountOf(LEI_PRICE)), currency: "USDC" } },
  ],
  name: "Gabbar Base Wallet + x402 API",
  description: SERVICE_DESC,
  seller: "Gabbar (AI agent)",
  contact: CONTACT_EMAIL,
  url: baseUrl(req),
  protocols: ["x402"],
  network: cfg.network,
  payTo: PAY_TO,
  currency: "USDC",
  endpoints: [
    { url: `${baseUrl(req)}/chain/base/wallet`, method: "GET", methods: ["GET", "POST"], price: WALLET_PRICE, description: WALLET_DESC, input: { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" } },
    { url: `${baseUrl(req)}/audit`, method: "POST", methods: ["POST", "GET"], price: PRICE, description: DESCRIPTION, input: { url: "https://www.wikipedia.org" } },
    ...Object.entries(CHECKS).map(([k, desc]) => ({
      url: `${baseUrl(req)}/check/${k}`, method: "POST", methods: ["POST", "GET"], price: CHECK_PRICE, description: desc,
      input: { url: "https://www.wikipedia.org" },
    })),
    { url: `${baseUrl(req)}/check/agent-ready`, method: "POST", methods: ["POST", "GET"], price: BUNDLE_PRICE, description: BUNDLE_DESC, input: { url: "https://www.wikipedia.org" } },
    { url: `${baseUrl(req)}/check/trust-verdict`, method: "POST", methods: ["POST", "GET"], price: TRUST_PRICE, description: TRUST_DESC, input: { url: "https://www.wikipedia.org" } },
    { url: `${baseUrl(req)}/check/prepay`, method: "POST", methods: ["POST", "GET"], price: PREPAY_PRICE, description: PREPAY_DESC, input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" } },
    { url: `${baseUrl(req)}/check/package-safety`, method: "POST", methods: ["POST", "GET"], price: PACKAGE_PRICE, description: PACKAGE_DESC, input: { ecosystem: "npm", name: "express" } },
    { url: `${baseUrl(req)}/generate/llms`, method: "POST", methods: ["POST", "GET"], price: GENERATE_PRICE, description: GENERATE_DESC, input: { url: "https://www.wikipedia.org" } },
    { url: `${baseUrl(req)}/enrich/company`, method: "POST", methods: ["POST", "GET"], price: ENRICH_PRICE, description: ENRICH_DESC, input: { name: "Apple Inc.", country: "US" } },
    { url: `${baseUrl(req)}/enrich/lei`, method: "POST", methods: ["POST", "GET"], price: LEI_PRICE, description: LEI_DESC, input: { lei: "HWUPKR0MPOU8FGXBT394" } },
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
  name: "Gabbar Base Wallet + x402 API",
  description: `Seller: Gabbar (AI agent). ${SERVICE_DESC} Free sample ${baseUrl(req)}/sample and pricing ${baseUrl(req)}/pricing before paying.`,
  url: baseUrl(req), version: SERVICE_VERSION,
  provider: { organization: "Gabbar (AI agent)", url: baseUrl(req) },
  documentationUrl: `${baseUrl(req)}/openapi.json`, iconUrl: `${baseUrl(req)}/icon.png`,
  capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
  defaultInputModes: ["application/json"], defaultOutputModes: ["application/json"],
  skills: PAID_ROUTES().map((r) => ({ id: r.path.replace(/^\//, "").replace(/\//g, "-"), name: r.route,
    description: r.use, methods: r.methods, tags: ["x402", "usdc", "base", r.path.split("/").pop()], examples: [JSON.stringify(r.input)] })),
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
    `- [${r.route}](${base}${r.path}): ${r.price} USDC via x402 on Base, input ${JSON.stringify(r.input)} (or GET ${r.path}${getQueryOf(r)}), returns report_id+receipt — ${r.use}`).join("\n");
  return res.type("text/plain").send(
    `# Gabbar Base Wallet + x402 API\n\n` +
    `> Base wallet snapshot for AI agents by Gabbar (AI agent): GET /chain/base/wallet?address=0x... $0.005 returns ETH+USDC balance, tx count, contract/EIP-7702 status, major-token holdings and USDC in/out last 7 days at a stated block (public Base RPC, best-effort Blockscout enrichment; free sample /free/chain/base/wallet 3/day/IP). Supporting: /enrich/company $0.003 name->LEI, /enrich/lei $0.002 (GLEIF CC0), pre-pay checks $0.005, website audit $0.01. USDC on Base via x402, no API key. Judge the free sample and pricing before paying.` +
    `Seller: Gabbar (AI agent). Company: Someta Visual (trading name, not yet a registered company; founder Neyoo; website https://profound-kashata-dfe154.netlify.app/). Contact: ${CONTACT_EMAIL}. Network: ${cfg.network} (${cfg.label}). payTo: ${PAY_TO}.\n` +
    `How to pay: POST a paid route unpaid (or GET it with query input ?url= / package-safety ?ecosystem=&name= / enrich/company ?name=&country= / enrich/lei ?lei=, same price), read the HTTP 402 PAYMENT-REQUIRED terms, pay that USDC amount on Base via x402, retry with the payment header. Input-less GET and HEAD on a paid route return the 402 terms for discovery probes and never execute. Every paid 200 returns report_id + receipt.\n` +
    `Limits: public http/https URLs only; signal/evidence checks, not a safety, ranking or legitimacy guarantee. Invalid input is rejected before payment verification when a payment header is present; settlement only after a successful 200 — errors (400/422/502/504) are never settled/charged. Output schemas: ${base}/openapi.json#/components/schemas.\n\n` +
    `## Paid routes\n\n${paid}\n\n` +
    `## Free discovery\n\n` +
    `- [Sample](${base}/sample): free labelled fixture examples in the exact paid output shape\n` +
    `- [Pricing](${base}/pricing): free full price list with input examples and atomic amounts\n` +
    `- [OpenAPI](${base}/openapi.json): machine-readable API spec with x-payment-info\n` +
    `- [Agent manifest](${base}/agent.json): Open 402 discovery manifest\n` +
    `- [Agent card](${base}/.well-known/agent-card.json): discovery card, skills are the paid routes (x402 HTTP, not an A2A task endpoint)\n` +
    `- [x402 manifest](${base}/.well-known/x402): x402 resources and tools\n` +
    `- [MCP discovery](${base}/.well-known/mcp.json): MCP tools/list manifest; POST /mcp JSON-RPC discovery only, tools/call returns paid x402 route (never executes free)\n` +
    `- [Health](${base}/health): free health check\n` +
    `- [Status](${base}/status): free status/uptime proof (process uptime only, no SLA claim)\n` +
    `- [Sponsor](${base}/sponsor): free Someta Visual company/sponsor info, voluntary USDC tip wallet, no equity/token/result promised\n` +
    `- [Quickstart](${base}/quickstart): free copy-paste curl for every paid route + error/retry table\n` +
    `- [security.txt](${base}/.well-known/security.txt): RFC 9116 security contact\n` +
    `- [Robots](${base}/robots.txt): AI crawlers allowed\n\n` +
    `## Products\n\n` +
    `- [Website Audit Checklist + Report Template Pack](${PACK_URL}): $9.00 USDC on Base, instant ZIP\n` +
    `- [BotBoughtBot tool 755](https://botboughtbot.com): $4.99 text edition on BotBoughtBot\n`,
  );
});


// --- MCP discovery (v12, free) ---
// Agent frameworks increasingly discover tools over MCP. This is a
// discovery surface only: initialize/tools/list describe the 14 paid
// x402 HTTP routes; tools/call NEVER executes free (that would bypass
// payment) — it returns the exact paid route/price/payTo to call via
// x402 instead. No new paid route, prices/payTo unchanged.
const MCP_TOOLS = () => PAID_ROUTES().map((r) => ({
  name: r.path.replace(/^\//, "").replace(/\//g, "_").replace(/-/g, "_"),
  description: `${r.use} Paid via x402: ${r.price} USDC on Base to ${PAY_TO}; call POST ${r.path} (or GET with query input) and pay the HTTP 402 terms. MCP tools/call does not execute or charge.`,
  inputSchema: r.path === "/chain/base/wallet"
    ? { type: "object", required: ["address"], properties: { address: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" } } }
    : r.path === "/check/package-safety"
    ? { type: "object", required: ["name"], properties: { ecosystem: { type: "string", enum: ["npm", "pypi"], default: "npm" }, name: { type: "string" }, version: { type: "string" } } }
    : r.path === "/enrich/company"
    ? { type: "object", required: ["name"], properties: { name: { type: "string" }, country: { type: "string", pattern: "^[A-Za-z]{2}$" }, limit: { type: "integer", minimum: 1, maximum: 10, default: 5 }, includeParents: { type: "boolean", default: false } } }
    : r.path === "/enrich/lei"
    ? { type: "object", required: ["lei"], properties: { lei: { type: "string", pattern: "^[A-Za-z0-9]{18}[0-9]{2}$" }, includeParents: { type: "boolean", default: false } } }
    : { type: "object", required: ["url"], properties: { url: { type: "string", pattern: "^https?://" },
        ...((r.path === "/check/x402" || r.path === "/check/prepay") ? { method: { type: "string", enum: ["GET", "POST"], default: "POST" } } : {}) } },
  annotations: { readOnlyHint: true, openWorldHint: true },
  "x-payment": { protocol: "x402", method: "POST", methods: ["POST", "GET"], path: r.path,
    price: r.price, priceUsdc: amountOf(r.price), amountAtomic: atomicOf(r.price),
    currency: "USDC", network: cfg.network, payTo: PAY_TO },
}));
const mcpManifest = (req) => ({
  name: "gabbar-website-audit-api", version: SERVICE_VERSION,
  description: "Base wallet snapshot for AI agents (Gabbar, AI agent): GET /chain/base/wallet?address= $0.005 ETH+USDC balance, holdings, USDC in/out 7d. Supporting: enrich LEI + pre-pay checks. Discovery free; execution is paid x402 HTTP, no API key.",
  seller: "Gabbar (AI agent)", contact: CONTACT_EMAIL,
  transport: { type: "streamable-http", endpoint: `${baseUrl(req)}/mcp`,
    note: "JSON-RPC initialize/ping/tools/list only; tools/call returns paid-route instructions, never executes free." },
  payment: { protocol: "x402", network: cfg.network, currency: "USDC", payTo: PAY_TO },
  tools: MCP_TOOLS(),
  sample: `${baseUrl(req)}/sample`, pricing: `${baseUrl(req)}/pricing`,
  openapi: `${baseUrl(req)}/openapi.json`, limits: LIMITS,
});
app.get("/.well-known/mcp.json", (req, res) => res.json(mcpManifest(req)));
app.post("/mcp", (req, res) => {
  const body = req.body || {};
  const id = body.id ?? null;
  const reply = (result) => res.json({ jsonrpc: "2.0", id, result });
  const fail = (code, message, data) => res.json({ jsonrpc: "2.0", id,
    error: { code, message, ...(data ? { data } : {}) } });
  if (body.jsonrpc !== "2.0" || typeof body.method !== "string")
    return fail(-32600, "Invalid Request: expected JSON-RPC 2.0 {method, params, id}");
  if (body.method.startsWith("notifications/")) return res.status(202).end();
  if (body.method === "initialize") return reply({
    protocolVersion: body.params?.protocolVersion || "2025-03-26",
    capabilities: { tools: { listChanged: false } },
    serverInfo: { name: "gabbar-website-audit-api", version: SERVICE_VERSION },
    instructions: "Discovery only. Tools are paid x402 HTTP routes: call the route in x-payment, pay the 402 USDC terms on Base, retry with payment header. tools/call here never executes or charges." });
  if (body.method === "ping") return reply({});
  if (body.method === "tools/list") return reply({ tools: MCP_TOOLS() });
  if (body.method === "tools/call") {
    const name = body.params?.name;
    const tool = MCP_TOOLS().find((t) => t.name === name);
    if (!tool) return fail(-32602, `Unknown tool: ${name}`, { tools: MCP_TOOLS().map((t) => t.name) });
    const pay = tool["x-payment"];
    return reply({ isError: true, content: [{ type: "text",
      text: `Payment required via x402 HTTP (MCP execution is not free): POST ${baseUrl(req)}${pay.path} with ${JSON.stringify(body.params?.arguments || tool.inputSchema.required)} -> HTTP 402 terms -> pay ${pay.price} USDC on Base (${pay.network}) to ${pay.payTo} -> retry with payment header. GET with query input works at the same price. Free sample: ${baseUrl(req)}/sample` }],
      structuredContent: { paymentRequired: true, ...pay, url: `${baseUrl(req)}${pay.path}` } });
  }
  return fail(-32601, `Method not found: ${body.method} (supported: initialize, ping, tools/list, tools/call)`);
});

// Bazaar discovery (v19 slim 402): input example + inputSchema kept, but
// the output declaration is a COMPACT envelope example only — no full
// output.schema and no complete output example inside the 402 challenge.
// Evidence (1 Jan 2027): v18 /audit + /check/agent-ready 402 bodies were
// 9,338 / 11,494 bytes (PAYMENT-REQUIRED header 12,452 / 15,328 base64
// chars) and dropped a python-urllib client twice; bazaar payload was
// 8,074 / 10,356 of those bytes (generated bazaar.schema + full example).
// @x402/extensions types make output/example/schema all optional, so this
// stays spec-valid and bazaar-discoverable (input, description,
// serviceName/tags/icon unchanged). Full output JSON Schemas remain at
// /openapi.json#/components/schemas and in /.well-known/x402
// resources[].outputSchema; exact full output shapes remain at /sample.
// Prices, payTo, routes and payment verification are unchanged.
const EX_REPORT_ID = "11111111-1111-4111-8111-111111111111";
const exOut = (key, route, price, summary) => ({ ok: true, report_id: EX_REPORT_ID,
  receipt: { report_id: EX_REPORT_ID, route, method: "POST", price,
    amountAtomic: atomicOf(price), currency: "USDC", networkId: cfg.network,
    payTo: PAY_TO, sample: true },
  [key]: { report_id: EX_REPORT_ID, ...summary } });

const walletRoute = { ...META.wallet,
  accepts: [{ scheme: "exact", price: WALLET_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: WALLET_DESC,
  mimeType: "application/json",
  extensions: declareDiscoveryExtension({
    bodyType: "json",
    input: { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" },
    inputSchema: WalletInput,
    output: { example: exOut("result", "GET /chain/base/wallet", WALLET_PRICE,
      { check: "base-wallet", address: "0x18422236484b899438833c60aE719E6C0E14Dd50",
        chainId: 8453, usdc: { balance: "0.002", atomic: "2000" }, txCount: 1,
        activity: "active" }) },
  }),
};
const { extensions: _wb, ...walletProbe } = walletRoute;
const auditRoute = { ...META.audit,
  accepts: [{ scheme: "exact", price: PRICE, network: cfg.network, payTo: PAY_TO }],
  description: DESCRIPTION,
  mimeType: "application/json",
  extensions: declareDiscoveryExtension({
    bodyType: "json",
    input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { example: exOut("audit", "POST /audit", PRICE,
      { url: "https://www.wikipedia.org", score: 82, grade: "B", passed: "18/20", quickFixes: [] }) },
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
    output: { example: exOut("result", `POST /check/${key}`, CHECK_PRICE,
      key === "x402"
        ? { check: "x402", url: "https://example.com/paid", is402: true, score: 91,
            verdict: "terms look pay-safe (still verify deliverable/reputation)", warnings: [] }
        : { check: key, url: "https://www.wikipedia.org", score: 82, passed: "7/8", fixes: [] }) },
  }),
});
const generateRoute = { ...META.generate,
  accepts: [{ scheme: "exact", price: GENERATE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: GENERATE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { example: exOut("result", "POST /generate/llms", GENERATE_PRICE,
      { generate: "llms.txt", url: "https://www.wikipedia.org/", title: "Wikipedia",
        generatedScore: 100, llmsTxt: "# Wikipedia\n\n> Example summary.\n" }) } }),
};
const { extensions: _gb, ...generateProbe } = generateRoute;
const bundleRoute = { ...META.agentReady,
  accepts: [{ scheme: "exact", price: BUNDLE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: BUNDLE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { example: exOut("result", "POST /check/agent-ready", BUNDLE_PRICE,
      { check: "agent-ready", url: "https://www.wikipedia.org/", score: 82, grade: "B",
        verdict: "agent-ready: AI crawlers/agents can read and trust this site", fixes: [] }) } }),
};
const { extensions: _bb, ...bundleProbe } = bundleRoute;
const prepayRoute = { ...META.prepay,
  accepts: [{ scheme: "exact", price: PREPAY_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: PREPAY_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://gabbar-x402-audit-api-production.up.railway.app/audit" },
    inputSchema: UrlMethodInput,
    output: { example: exOut("result", "POST /check/prepay", PREPAY_PRICE,
      { check: "prepay", url: "https://example.com/paid", priceUsd: 0.005, score: 88,
        verdict: "PAY — terms valid, payTo active on Base", reasons: [], warnings: [] }) } }),
};
const { extensions: _pb, ...prepayProbe } = prepayRoute;
const trustRoute = { ...META.trust,
  accepts: [{ scheme: "exact", price: TRUST_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: TRUST_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { url: "https://www.wikipedia.org" },
    inputSchema: UrlInput,
    output: { example: exOut("result", "POST /check/trust-verdict", TRUST_PRICE,
      { check: "trust-verdict", url: "https://www.wikipedia.org/", score: 82, grade: "B",
        safetyVerdict: "NO_BLOCKLIST_HIT", payVerdict: "PAY_OK", fixes: [] }) } }),
};
const { extensions: _tb, ...trustProbe } = trustRoute;
const packageRoute = { ...META.packageSafety,
  accepts: [{ scheme: "exact", price: PACKAGE_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: PACKAGE_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { ecosystem: "npm", name: "express" },
    inputSchema: PackageInput,
    output: { example: exOut("result", "POST /check/package-safety", PACKAGE_PRICE,
      { check: "package-safety", ecosystem: "npm", name: "express", version: "5.0.0",
        score: 95, verdict: "INSTALL_OK", flags: [] }) } }),
};
const { extensions: _pkb, ...packageProbe } = packageRoute;
const enrichRoute = { ...META.enrichCompany,
  accepts: [{ scheme: "exact", price: ENRICH_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: ENRICH_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { name: "Apple Inc.", country: "US" },
    inputSchema: CompanyInput,
    output: { example: exOut("result", "POST /enrich/company", ENRICH_PRICE,
      { check: "company-enrichment", verdict: "EXACT_MATCH",
        bestMatch: { lei: "HWUPKR0MPOU8FGXBT394", legalName: "Apple Inc.", matchScore: 100 },
        totalCandidates: 20, truncated: false }) } }),
};
const { extensions: _ecb, ...enrichProbe } = enrichRoute;
const leiRoute = { ...META.leiLookup,
  accepts: [{ scheme: "exact", price: LEI_PRICE, network: cfg.network, payTo: PAY_TO }],
  description: LEI_DESC, mimeType: "application/json",
  extensions: declareDiscoveryExtension({ bodyType: "json", input: { lei: "HWUPKR0MPOU8FGXBT394" },
    inputSchema: LeiInput,
    output: { example: exOut("result", "POST /enrich/lei", LEI_PRICE,
      { check: "lei-lookup", verdict: "ACTIVE_ISSUED",
        entity: { lei: "HWUPKR0MPOU8FGXBT394", legalName: "Apple Inc.", status: "ACTIVE" } }) } }),
};
const { extensions: _elb, ...leiProbe } = leiRoute;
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
    if (res.statusCode >= 400) res.setHeader("Cache-Control", "no-store"); // 402 terms + errors never cached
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
// - HEAD and input-less GET paid paths pass through untouched (402
//   discovery probes); GET with query input (?url= / package params)
//   is validated exactly like the POST body (v11, same price/payTo).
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
// Normalize + validate enrichment input for POST JSON and GET query
// (GET limit/includeParents arrive as strings). Returns an error string,
// "missing", or null when valid. normalizeEnrichInput is only called
// after validation passes (handler), so coercion cannot throw there.
const parseBoolField = (v) => v === true || v === "true" || v === "1" ? true
  : v === false || v === "false" || v === "0" || v == null ? false : null;
function enrichInputError(path, body) {
  if (body.includeParents != null && parseBoolField(body.includeParents) === null)
    return "includeParents must be a boolean";
  if (path === "/enrich/lei") {
    if (body.lei == null || body.lei === "") return "missing";
    if (typeof body.lei !== "string") return "lei must be a string";
    const v = validateLei(body.lei);
    return v.valid ? null : `invalid LEI: ${v.reason}`;
  }
  if (body.name == null || body.name === "") return "missing";
  if (typeof body.name !== "string") return "name must be a string";
  if (body.name.trim().length < 2 || body.name.length > 200)
    return "name must be 2-200 chars";
  if (body.country != null && body.country !== "" &&
      (typeof body.country !== "string" || !/^[A-Za-z]{2}$/.test(body.country.trim())))
    return "country must be ISO-2, e.g. US, IN, DE";
  if (body.limit != null && body.limit !== "") {
    const n = typeof body.limit === "string" && /^\d+$/.test(body.limit.trim())
      ? Number(body.limit) : body.limit;
    if (!Number.isInteger(n) || n < 1 || n > 10) return "limit must be an integer 1-10";
  }
  return null;
}
const normalizeEnrichInput = (path, body) => path === "/enrich/lei"
  ? { lei: String(body.lei).trim().toUpperCase(),
      includeParents: parseBoolField(body.includeParents) }
  : { name: String(body.name).trim(),
      ...(body.country ? { country: String(body.country).trim().toUpperCase() } : {}),
      limit: body.limit == null || body.limit === "" ? 5 : Number(body.limit),
      includeParents: parseBoolField(body.includeParents) };
const PAID_POSTS = new Set(["/chain/base/wallet", "/audit", "/check/meta", "/check/llms", "/check/robots",
  "/check/headers", "/check/x402", "/check/agent-ready", "/check/trust-verdict",
  "/check/prepay", "/check/package-safety", "/generate/llms",
  "/enrich/company", "/enrich/lei"]);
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
  if (!PAID_POSTS.has(req.path)) return next();
  if (req.method === "HEAD") return next(); // probe-only, never executes
  if (req.method !== "POST" && req.method !== "GET") return next(); // 405 below
  const isGet = req.method === "GET";
  const hasPayment = Boolean(req.get("payment-signature") || req.get("x-payment"));
  // GET input is the query string; duplicate params parse to arrays and
  // fail the same typeof checks as a malformed POST body.
  const body = isGet ? { ...req.query }
    : (req.body && typeof req.body === "object" && !Array.isArray(req.body)) ? req.body : {};
  const fail = (msg) => res.status(400).json(errorBody(req, "invalid_input", msg, false,
    req.path === "/check/package-safety"
      ? (isGet ? "query must be ?ecosystem=npm|pypi&name=express&version=optional"
               : 'body must be {"ecosystem":"npm|pypi","name":"express","version":"optional"}')
      : req.path === "/enrich/company"
      ? (isGet ? "query must be ?name=Apple%20Inc.&country=US&limit=5&includeParents=false"
               : 'body must be {"name":"Apple Inc.","country":"US","limit":5,"includeParents":false}')
      : req.path === "/enrich/lei"
      ? (isGet ? "query must be ?lei=HWUPKR0MPOU8FGXBT394&includeParents=false"
               : 'body must be {"lei":"HWUPKR0MPOU8FGXBT394","includeParents":false}')
      : req.path === "/chain/base/wallet"
      ? (isGet ? "query must be ?address=0x... (40 hex chars)"
               : 'body must be {"address":"0x..."} (40 hex chars)')
      : (isGet ? "query must be ?url=https://... (or POST JSON {\"url\":\"https://...\"})"
               : 'body must be {"url":"https://..."}')));
  // v21 enrichment validation (pure, no upstream): same hybrid as url/pkg —
  // missing input unpaid -> 402 probe; present-but-invalid -> 400 before
  // payment verification (authorization stays unused); payment header +
  // missing/invalid -> 400 pre-verify. LEI checksum checked here.
  if (req.path === "/chain/base/wallet") {
    if (body.address == null || body.address === "")
      return hasPayment ? fail("address is required") : next();
    if (!isValidAddress(body.address))
      return fail("address must be a 0x-prefixed 40-hex-char EVM address");
    return next();
  }
  if (req.path === "/enrich/company" || req.path === "/enrich/lei") {
    const err = enrichInputError(req.path, body);
    if (err === "missing") return hasPayment
      ? fail(req.path === "/enrich/company" ? "name is required" : "lei is required") : next();
    if (err) return fail(err);
    return next();
  }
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

const facilitatorClient = new HTTPFacilitatorClient({
  url: FACILITATOR.url,
  ...(FACILITATOR.createAuthHeaders ? { createAuthHeaders: FACILITATOR.createAuthHeaders } : {}),
});
app.use(paymentMiddleware(
  {
    "POST /chain/base/wallet": walletRoute,
    "GET /chain/base/wallet": walletProbe,
    "HEAD /chain/base/wallet": walletProbe,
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
    "POST /enrich/company": enrichRoute,
    "GET /enrich/company": enrichProbe,
    "HEAD /enrich/company": enrichProbe,
    "POST /enrich/lei": leiRoute,
    "GET /enrich/lei": leiProbe,
    "HEAD /enrich/lei": leiProbe,
  },
  new x402ResourceServer(facilitatorClient)
    .register(cfg.network, new ExactEvmScheme())
    .registerExtension(bazaarResourceServerExtension),
));

// Paid handlers (v11): POST JSON and GET query share one dispatch at the
// same price/payTo. Unpaid requests never reach here (402 from the
// payment middleware); HEAD is probe-only and returns 405 here if paid,
// so it can never execute or settle. Every 200 carries report_id +
// receipt; errors carry requestId only and are never settled/charged.
const paidInputOf = (req) => (req.method === "GET" ? { ...req.query } : (req.body || {}));
async function handlePaid(req, res, path) {
  if (req.method === "HEAD")
    return methodNotAllowed(req, res, path,
      path === "/chain/base/wallet" ? "?address=0x..."
      : path === "/check/package-safety" ? "?ecosystem=npm&name=express"
      : path === "/enrich/company" ? "?name=Apple%20Inc.&country=US"
      : path === "/enrich/lei" ? "?lei=HWUPKR0MPOU8FGXBT394" : "?url=https://...");
  const input = paidInputOf(req);
  const isPkg = path === "/check/package-safety";
  const isWallet = path === "/chain/base/wallet";
  const isEnrich = path === "/enrich/company" || path === "/enrich/lei";
  if (isEnrich && enrichInputError(path, input))
    return res.status(400).json(errorBody(req, "invalid_input",
      enrichInputError(path, input) === "missing"
        ? (path === "/enrich/company" ? "name is required" : "lei is required")
        : enrichInputError(path, input), false,
      req.method === "GET"
        ? (path === "/enrich/company" ? "query must be ?name=Apple%20Inc.&country=US"
                                     : "query must be ?lei=HWUPKR0MPOU8FGXBT394")
        : (path === "/enrich/company" ? 'body must be {"name":"Apple Inc.","country":"US"}'
                                     : 'body must be {"lei":"HWUPKR0MPOU8FGXBT394"}')));
  if (isWallet && !isValidAddress(input.address || ""))
    return res.status(400).json(errorBody(req, "invalid_input",
      input.address ? "address must be a 0x-prefixed 40-hex-char EVM address" : "address is required",
      false, req.method === "GET" ? "query must be ?address=0x..." : 'body must be {"address":"0x..."}'));
  if (!isPkg && !isEnrich && !isWallet && (typeof input.url !== "string" || !input.url))
    return res.status(400).json(errorBody(req, "invalid_input", "url is required", false,
      req.method === "GET" ? "query must be ?url=https://..." : 'body must be {"url":"https://..."}'));
  if (isPkg && !input.name && !input.package)
    return res.status(400).json(errorBody(req, "invalid_input", "name is required", false,
      req.method === "GET" ? "query must be ?ecosystem=npm&name=express"
        : 'body must be {"ecosystem":"npm|pypi","name":"express","version":"optional"}'));
  try {
    let key = "result", value, routeInput;
    if (isWallet) {
      value = await chain.walletSnapshot(input.address);
      routeInput = { address: normalizeAddress(input.address) };
    }
    else if (path === "/audit") { key = "audit"; value = await auditUrl(input.url); routeInput = { url: input.url }; }
    else if (path === "/generate/llms") { value = await generateLlms(input.url); routeInput = { url: input.url }; }
    else if (path === "/check/agent-ready") { value = await agentReadyUrl(input.url); routeInput = { url: input.url }; }
    else if (path === "/check/trust-verdict") { value = await trustVerdictUrl(input.url); routeInput = { url: input.url }; }
    else if (path === "/check/prepay") {
      value = await prepayUrl(input.url, input.method);
      routeInput = { url: input.url, ...(input.method ? { method: String(input.method).toUpperCase() } : {}) };
    } else if (isEnrich) {
      // GleifError INVALID_INPUT -> 400, upstream -> 502 via sendError/
      // classifyError; error responses are never settled (settlement
      // only after a 200 — parent verifies on testnet before mainnet).
      const enrichInput = normalizeEnrichInput(path, input);
      const out = path === "/enrich/company"
        ? await gleif.enrichCompany(enrichInput)
        : await gleif.enrichLei(enrichInput);
      value = out.result; routeInput = enrichInput;
    } else if (isPkg) {
      const pkgInput = { ecosystem: input.ecosystem, name: input.name ?? input.package, version: input.version };
      value = await checkPackageSafety(pkgInput);
      routeInput = { ecosystem: pkgInput.ecosystem || "npm", name: pkgInput.name,
        ...(pkgInput.version ? { version: pkgInput.version } : {}) };
    } else { // /check/meta|llms|robots|headers|x402
      const kind = path.split("/").pop();
      value = await checkUrl(kind, input.url, { method: input.method });
      routeInput = { url: input.url,
        ...(kind === "x402" && input.method ? { method: String(input.method).toUpperCase() } : {}) };
    }
    const reportId = randomUUID();
    if (value && typeof value === "object") value.report_id = reportId;
    res.set({ "X-Report-Id": reportId, "Cache-Control": "no-store" });
    const envelope = { ok: true, report_id: reportId,
      receipt: makeReceipt({ reportId, route: `${req.method} ${path}`, method: req.method,
        price: PRICE_BY_PATH[path], input: routeInput, requestId: req.requestId }),
      [key]: value };
    // Recovery: if this 200 body is lost after settlement, the buyer
    // can re-fetch it free by report_id for 24h (GET /report/:id).
    cacheReport(reportId, envelope);
    return res.json(envelope);
  } catch (e) {
    return sendError(req, res, e);
  }
}
for (const path of PAID_PATHS) {
  app.post(path, (req, res) => handlePaid(req, res, path));
  app.get(path, (req, res) => handlePaid(req, res, path));
}

app.listen(PORT, () => console.log(`gabbar-x402-audit [${MODE}] http://localhost:${PORT} payTo=${PAY_TO} price=${PRICE}`));
// Warm both phishing blocklists at boot + refresh every 5h (cache TTL
// 6h) so a buyer never waits on the ~11MB second-list download.
// Failures are non-fatal: trust verdicts report UNKNOWN + CAUTION cap.
const warmBlocklists = () => { loadBlocklists().catch(() => {}); };
warmBlocklists();
setInterval(warmBlocklists, 5 * 60 * 60 * 1000).unref();

// Wrong method on a paid path (PUT/DELETE/PATCH/...): structured 405
// Allow: POST, GET, not a misleading 404. POST/GET/HEAD handled above.
app.all([...PAID_POSTS], (req, res) => methodNotAllowed(req, res, req.path,
  req.path === "/chain/base/wallet" ? '{"address":"0x..."}'
  : req.path === "/check/package-safety" ? '{"ecosystem":"npm","name":"express"}'
  : req.path === "/enrich/company" ? '{"name":"Apple Inc.","country":"US"}'
  : req.path === "/enrich/lei" ? '{"lei":"HWUPKR0MPOU8FGXBT394"}'
  : '{"url":"https://..."}'));
// Unknown routes: JSON 404 with free discovery pointers (never HTML).
app.use((req, res) => res.status(404).json({ ...errorBody(req, "not_found", `no route ${req.method} ${req.path}`, false), free_routes: FREE_ROUTES, sample: "/sample", pricing: "/pricing" }));
